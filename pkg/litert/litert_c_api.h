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

#ifndef LITERT_C_API_H
#define LITERT_C_API_H

#ifdef __cplusplus
extern "C" {
#endif

typedef void* LiteRTLMEngine;

// litert_lm_wrapper_engine_create initializes a LiteRT-LM C++ Engine and Conversation.
LiteRTLMEngine litert_lm_wrapper_engine_create(const char* model_path, const char* backend);

// Returns 1 when the real model could not be loaded and the engine is the
// built-in keyword stub, 0 when a real LiteRT-LM model is serving.
int litert_lm_wrapper_engine_is_stub(LiteRTLMEngine engine);

// litert_lm_engine_generate calls the LiteRT-LM C++ engine to generate text for the given prompt.
// `system_instruction` (may be NULL or empty) is given to the model as the
// conversation's system message and `prompt` as the user message.
char* litert_lm_engine_generate(LiteRTLMEngine engine, const char* system_instruction, const char* prompt);

// A generation in progress, started by litert_lm_engine_stream_begin.
typedef void* LiteRTLMStream;

// Starts generating an answer and blocks only until at least `min_chars`
// characters of it have arrived, or it has finished. `*early` receives a copy
// of the text so far (release with litert_lm_free_string) and `*finished` is 1
// if the whole answer is already in. Every stream must be passed to
// litert_lm_engine_stream_finish exactly once. Returns NULL only for a NULL
// engine.
// `system_instruction` and `prompt` are as for litert_lm_engine_generate.
LiteRTLMStream litert_lm_engine_stream_begin(LiteRTLMEngine engine, const char* system_instruction, const char* prompt, int min_chars, char** early, int* finished);

// Waits for the rest of the answer, or stops it first when `cancel` is non-zero,
// then releases the stream. Returns the full text received (release with
// litert_lm_free_string).
char* litert_lm_engine_stream_finish(LiteRTLMStream stream, int cancel);

// litert_lm_free_string frees memory allocated for the C string response.
void litert_lm_free_string(char* str);

// litert_lm_engine_destroy cleans up the LiteRT-LM C++ Engine resource.
void litert_lm_engine_destroy(LiteRTLMEngine engine);

#ifdef __cplusplus
}
#endif

#endif // LITERT_C_API_H
