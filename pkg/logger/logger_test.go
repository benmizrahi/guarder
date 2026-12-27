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
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLogger_SetLevel(t *testing.T) {
	SetLevel(LevelDebug)
	assert.Equal(t, LevelDebug, GetLevel())

	SetLevel(LevelError)
	assert.Equal(t, LevelError, GetLevel())

	SetLevel(LevelInfo)
	assert.Equal(t, LevelInfo, GetLevel())
}

func TestLogger_SetLevelFromEnv(t *testing.T) {
	os.Setenv("LOG_LEVEL", "DEBUG")
	SetLevelFromEnv()
	assert.Equal(t, LevelDebug, GetLevel())

	os.Setenv("LOG_LEVEL", "ERROR")
	SetLevelFromEnv()
	assert.Equal(t, LevelError, GetLevel())

	os.Setenv("LOG_LEVEL", "INFO")
	SetLevelFromEnv()
	assert.Equal(t, LevelInfo, GetLevel())

	os.Unsetenv("LOG_LEVEL")
	SetLevelFromEnv()
	assert.Equal(t, LevelInfo, GetLevel())
}
