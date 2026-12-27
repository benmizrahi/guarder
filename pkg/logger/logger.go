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

package logger

import (
	"log"
	"os"
	"strings"
	"sync/atomic"
)

// Level represents the severity level of a log message.
type Level int32

const (
	// LevelDebug enables DEBUG, INFO, and ERROR logs.
	LevelDebug Level = iota
	// LevelInfo enables INFO and ERROR logs.
	LevelInfo
	// LevelError enables only ERROR logs.
	LevelError
)

var currentLevel atomic.Int32

func init() {
	SetLevelFromEnv()
}

// SetLevelFromEnv initializes the logger level from the LOG_LEVEL environment variable.
// Supported values: "DEBUG", "INFO", "ERROR". Default is "INFO".
func SetLevelFromEnv() {
	val := strings.ToUpper(strings.TrimSpace(os.Getenv("LOG_LEVEL")))
	switch val {
	case "DEBUG":
		SetLevel(LevelDebug)
	case "ERROR":
		SetLevel(LevelError)
	default:
		SetLevel(LevelInfo)
	}
}

// SetLevel sets the active log level thread-safely.
func SetLevel(lvl Level) {
	currentLevel.Store(int32(lvl))
}

// GetLevel returns the current active log level.
func GetLevel() Level {
	return Level(currentLevel.Load())
}

// Debug logs a debug message if LOG_LEVEL <= DEBUG.
func Debug(format string, v ...any) {
	if GetLevel() <= LevelDebug {
		log.Printf("[DEBUG] "+format, v...)
	}
}

// Info logs an informational message if LOG_LEVEL <= INFO.
func Info(format string, v ...any) {
	if GetLevel() <= LevelInfo {
		log.Printf("[INFO] "+format, v...)
	}
}

// Warn logs a warning message if LOG_LEVEL <= INFO.
func Warn(format string, v ...any) {
	if GetLevel() <= LevelInfo {
		log.Printf("[WARN] "+format, v...)
	}
}

// Error logs an error message if LOG_LEVEL <= ERROR.
func Error(format string, v ...any) {
	if GetLevel() <= LevelError {
		log.Printf("[ERROR] "+format, v...)
	}
}

// Fatal logs a fatal error message and terminates execution.
func Fatal(format string, v ...any) {
	log.Fatalf("[FATAL] "+format, v...)
}
