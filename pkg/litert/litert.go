// Copyright 2026 Google LLC.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package litert

/*
#cgo CXXFLAGS: -std=c++17 -I${SRCDIR}/../../include
#cgo LDFLAGS: -L${SRCDIR}/../../lib -llitert-lm -Wl,-rpath,${SRCDIR}/../../lib
#include "litert_c_api.h"
#include <stdlib.h>
*/
import "C"
import (
	"fmt"
	"path/filepath"
	"sync"
	"unsafe"
)

// ModelInfo holds details about the active LiteRT model.
type ModelInfo struct {
	ModelPath      string `json:"model_path"`
	ModelName      string `json:"model_name"`
	Backend        string `json:"backend"`
	IsLoaded       bool   `json:"is_loaded"`
	InferenceCount int64  `json:"inference_count,omitempty"`
}

// Engine wraps the LiteRT-LM C++ Engine.
type Engine struct {
	mu             sync.Mutex
	handle         C.LiteRTLMEngine
	ModelPath      string
	Backend        string
	inferenceCount int64
	stub           bool
}

// NewEngine creates and initializes a LiteRT-LM C++ Engine instance.
func NewEngine(modelPath string, backend string) (*Engine, error) {
	if abs, err := filepath.Abs(modelPath); err == nil {
		modelPath = abs
	}
	cModelPath := C.CString(modelPath)
	defer C.free(unsafe.Pointer(cModelPath))

	cBackend := C.CString(backend)
	defer C.free(unsafe.Pointer(cBackend))

	handle := C.litert_lm_wrapper_engine_create(cModelPath, cBackend)
	if handle == nil {
		return nil, fmt.Errorf("failed to create LiteRT-LM C++ engine for model path: %s", modelPath)
	}

	return &Engine{
		handle:    handle,
		ModelPath: modelPath,
		Backend:   backend,
		stub:      C.litert_lm_wrapper_engine_is_stub(handle) != 0,
	}, nil
}

// IsStub reports whether the real model failed to load, in which case the
// engine answers from a built-in keyword list instead of running a model.
func (e *Engine) IsStub() bool {
	return e != nil && e.stub
}

// GetModelInfo returns metadata about the active engine model and backend.
func (e *Engine) GetModelInfo() ModelInfo {
	if e == nil {
		return ModelInfo{
			ModelName: "Fallback Mode",
			Backend:   "CPU Fallback",
			IsLoaded:  false,
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.stub {
		return ModelInfo{
			ModelPath:      e.ModelPath,
			ModelName:      "Keyword stub (model failed to load)",
			Backend:        "no model",
			IsLoaded:       false,
			InferenceCount: e.inferenceCount,
		}
	}

	modelName := filepath.Base(e.ModelPath)
	if modelName == "" || modelName == "." {
		modelName = "gemma-4-E2B-it.litertlm"
	}

	backend := e.Backend
	if backend == "" {
		backend = "CPU"
	}

	return ModelInfo{
		ModelPath:      e.ModelPath,
		ModelName:      modelName,
		Backend:        backend,
		IsLoaded:       e.handle != nil,
		InferenceCount: e.inferenceCount,
	}
}

// Generate sends a prompt to the LiteRT-LM C++ engine and returns the generated text response.
func (e *Engine) Generate(prompt string) (string, error) {
	return e.GenerateWithSystem("", prompt)
}

// GenerateWithSystem is Generate with a system instruction: the model receives
// systemInstruction as its system message and prompt as the user message.
func (e *Engine) GenerateWithSystem(systemInstruction, prompt string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.handle == nil {
		return "", fmt.Errorf("LiteRT engine is closed")
	}

	e.inferenceCount++

	cPrompt := C.CString(prompt)
	defer C.free(unsafe.Pointer(cPrompt))

	cSystem := C.CString(systemInstruction)
	defer C.free(unsafe.Pointer(cSystem))

	cResponse := C.litert_lm_engine_generate(e.handle, cSystem, cPrompt)
	if cResponse == nil {
		return "", fmt.Errorf("LiteRT C++ engine generation failed: null response returned")
	}
	defer C.litert_lm_free_string(cResponse)

	return C.GoString(cResponse), nil
}

// PendingAnswer is an answer whose beginning has arrived while the rest is still
// being generated. The engine stays reserved for it until Finish is called, so
// every PendingAnswer must be finished exactly once.
type PendingAnswer struct {
	// Early is the text received so far; Finished reports whether that is
	// already the whole answer.
	Early    string
	Finished bool

	engine *Engine
	stream C.LiteRTLMStream
	once   sync.Once
	full   string
}

// GenerateEarly starts generating an answer and returns as soon as at least
// minChars characters of it are available (or it has finished). Use it when the
// first word decides what to do and the rest can arrive later.
func (e *Engine) GenerateEarly(prompt string, minChars int) (*PendingAnswer, error) {
	return e.GenerateEarlyWithSystem("", prompt, minChars)
}

// GenerateEarlyWithSystem is GenerateEarly with a system instruction, as in
// GenerateWithSystem.
func (e *Engine) GenerateEarlyWithSystem(systemInstruction, prompt string, minChars int) (*PendingAnswer, error) {
	e.mu.Lock()
	if e.handle == nil {
		e.mu.Unlock()
		return nil, fmt.Errorf("LiteRT engine is closed")
	}
	e.inferenceCount++

	cPrompt := C.CString(prompt)
	defer C.free(unsafe.Pointer(cPrompt))

	var cEarly *C.char
	var cFinished C.int
	cSystem := C.CString(systemInstruction)
	defer C.free(unsafe.Pointer(cSystem))

	stream := C.litert_lm_engine_stream_begin(e.handle, cSystem, cPrompt, C.int(minChars), &cEarly, &cFinished)
	if stream == nil {
		e.mu.Unlock()
		return nil, fmt.Errorf("LiteRT C++ engine could not start generating")
	}
	early := ""
	if cEarly != nil {
		early = C.GoString(cEarly)
		C.litert_lm_free_string(cEarly)
	}
	// e.mu stays locked until Finish releases it.
	return &PendingAnswer{Early: early, Finished: cFinished != 0, engine: e, stream: stream}, nil
}

// Finish waits for the rest of the answer, or stops generation first when
// cancel is true, frees the engine for the next request and returns the full
// text received. It is safe to call more than once and from another goroutine.
func (p *PendingAnswer) Finish(cancel bool) string {
	p.once.Do(func() {
		c := C.int(0)
		if cancel {
			c = 1
		}
		cFull := C.litert_lm_engine_stream_finish(p.stream, c)
		if cFull != nil {
			p.full = C.GoString(cFull)
			C.litert_lm_free_string(cFull)
		}
		p.engine.mu.Unlock()
	})
	return p.full
}

// Close releases resources associated with the LiteRT-LM C++ engine.
func (e *Engine) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.handle != nil {
		C.litert_lm_engine_destroy(e.handle)
		e.handle = nil
	}
}
