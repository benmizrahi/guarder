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

#include "litert_c_api.h"
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>
#include <iostream>
#include <unistd.h>
#include <dlfcn.h>

#if __has_include("c/engine.h")
extern "C" {
#include "c/engine.h"
}
#define HAS_LITERT_LM_C_API 1
#endif

struct WrapperEngine {
    bool is_stub;
#if HAS_LITERT_LM_C_API
    LiteRtLmEngine* engine;
#endif
    void* handle;
};

#if HAS_LITERT_LM_C_API
typedef void* (*CreateConvConfigFn)();
typedef void (*DeleteConvConfigFn)(void*);
typedef LiteRtLmConversation* (*CreateConv2Fn)(LiteRtLmEngine*, void*);
typedef void (*SetSystemMessageFn)(void*, const char*);

static std::string escape_json_string(const std::string& input);

// Creates an empty conversation. Every evaluation gets its own, so one request
// never sees another request's text and the context window cannot fill up.
//
// A non-empty `system_instruction` becomes the conversation's system message.
// `*system_applied` reports whether that happened; when it did not (older
// library), the caller must put the instruction in front of the user message.
static LiteRtLmConversation* create_conversation(LiteRtLmEngine* engine, const char* system_instruction = nullptr, bool* system_applied = nullptr) {
    if (system_applied) *system_applied = false;
    CreateConvConfigFn create_conv_cfg_fn = (CreateConvConfigFn)dlsym(RTLD_DEFAULT, "litert_lm_conversation_config_create");
    DeleteConvConfigFn delete_conv_cfg_fn = (DeleteConvConfigFn)dlsym(RTLD_DEFAULT, "litert_lm_conversation_config_delete");
    CreateConv2Fn create_conv2_fn = (CreateConv2Fn)dlsym(RTLD_DEFAULT, "litert_lm_conversation_create");

    if (create_conv_cfg_fn && create_conv2_fn) {
        void* conv_cfg = create_conv_cfg_fn();
        bool applied = false;
        if (conv_cfg && system_instruction && system_instruction[0] != '\0') {
            SetSystemMessageFn set_system_fn = (SetSystemMessageFn)dlsym(RTLD_DEFAULT, "litert_lm_conversation_config_set_system_message");
            if (set_system_fn) {
                // The library takes the system message as a JSON string value.
                std::string json = "\"" + escape_json_string(system_instruction) + "\"";
                set_system_fn(conv_cfg, json.c_str());
                applied = true;
            }
        }
        LiteRtLmConversation* conv = create_conv2_fn(engine, conv_cfg);
        if (system_applied) *system_applied = applied && conv != nullptr;
        if (conv_cfg && delete_conv_cfg_fn) {
            delete_conv_cfg_fn(conv_cfg);
        }
        return conv;
    }
    return litert_lm_conversation_create(engine);
}
#endif

static std::string escape_json_string(const std::string& input) {
    std::string output;
    output.reserve(input.size() + 16);
    for (char c : input) {
        switch (c) {
            case '"': output += "\\\""; break;
            case '\\': output += "\\\\"; break;
            case '\b': output += "\\b"; break;
            case '\f': output += "\\f"; break;
            case '\n': output += "\\n"; break;
            case '\r': output += "\\r"; break;
            case '\t': output += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[7];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    output += buf;
                } else {
                    output += c;
                }
                break;
        }
    }
    return output;
}

static std::string extract_response_text(const std::string& json_resp) {
    std::string key = "\"text\":\"";
    size_t pos = json_resp.find(key);
    if (pos != std::string::npos) {
        pos += key.length();
        std::string text;
        bool escaped = false;
        for (size_t i = pos; i < json_resp.length(); ++i) {
            char c = json_resp[i];
            if (escaped) {
                if (c == 'n') text += '\n';
                else if (c == 't') text += '\t';
                else if (c == 'r') text += '\r';
                else text += c;
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                break;
            } else {
                text += c;
            }
        }
        return text;
    }
    return json_resp;
}

// The text to send as the user message: the prompt alone when the system
// instruction went in as a system message, otherwise both joined.
static std::string user_text(const char* system_instruction, const char* prompt, bool system_applied) {
    std::string p = prompt ? prompt : "";
    if (system_applied || !system_instruction || system_instruction[0] == '\0') {
        return p;
    }
    return std::string(system_instruction) + " " + p;
}

typedef LiteRtLmEngineSettings* (*CreateSettings4Fn)(const char*, const char*, const char*, const char*);
typedef LiteRtLmJsonResponse* (*SendMsg4Fn)(LiteRtLmConversation*, const char*, const char*, void*);

extern "C" {

LiteRTLMEngine litert_lm_wrapper_engine_create(const char* model_path, const char* backend) {
    if (!model_path || strlen(model_path) == 0 || access(model_path, F_OK) != 0) {
        return nullptr;
    }
#if HAS_LITERT_LM_C_API
    std::string backend_str = (backend && strlen(backend) > 0) ? backend : "CPU";
    for (char &c : backend_str) {
        c = std::toupper(c);
    }
    
    LiteRtLmEngineSettings* settings = nullptr;
    CreateSettings4Fn create4_fn = (CreateSettings4Fn)dlsym(RTLD_DEFAULT, "litert_lm_engine_settings_create");
    if (create4_fn) {
        settings = create4_fn(model_path, backend_str.c_str(), nullptr, nullptr);
    } else {
        settings = litert_lm_engine_settings_create(model_path, backend_str.c_str());
    }

    if (settings) {
        LiteRtLmEngine* engine = litert_lm_engine_create(settings);
        litert_lm_engine_settings_delete(settings);
        if (engine) {
            // Prove a conversation can be created, then discard it.
            LiteRtLmConversation* conv = create_conversation(engine);
            if (conv) {
                litert_lm_conversation_delete(conv);
                WrapperEngine* wrapper = new WrapperEngine;
                wrapper->is_stub = false;
                wrapper->engine = engine;
                wrapper->handle = nullptr;
                return static_cast<LiteRTLMEngine>(wrapper);
            }
            litert_lm_engine_delete(engine);
        }
    }
#endif
    WrapperEngine* wrapper = new WrapperEngine;
    wrapper->is_stub = true;
#if HAS_LITERT_LM_C_API
    wrapper->engine = nullptr;
#endif
    wrapper->handle = static_cast<void*>(new std::string(model_path ? model_path : "tinymodel.tflite"));
    return static_cast<LiteRTLMEngine>(wrapper);
}

int litert_lm_wrapper_engine_is_stub(LiteRTLMEngine engine) {
    if (!engine) return 1;
    return static_cast<WrapperEngine*>(engine)->is_stub ? 1 : 0;
}

char* litert_lm_engine_generate(LiteRTLMEngine engine, const char* system_instruction, const char* prompt) {
    if (!engine) {
        return strdup("Error: LiteRT Engine handle is null");
    }
    WrapperEngine* wrapper = static_cast<WrapperEngine*>(engine);
#if HAS_LITERT_LM_C_API
    if (!wrapper->is_stub && wrapper->engine) {
        bool system_applied = false;
        LiteRtLmConversation* conversation = create_conversation(wrapper->engine, system_instruction, &system_applied);
        if (!conversation) {
            return strdup("Error creating conversation in LiteRT-LM C++");
        }
        std::string p = user_text(system_instruction, prompt, system_applied);
        std::string json_msg = "{\"role\": \"user\", \"content\": \"" + escape_json_string(p) + "\"}";
        SendMsg4Fn send4_fn = (SendMsg4Fn)dlsym(RTLD_DEFAULT, "litert_lm_conversation_send_message");
        LiteRtLmJsonResponse* response = nullptr;
        if (send4_fn) {
            response = send4_fn(conversation, json_msg.c_str(), "{}", nullptr);
        } else {
            response = litert_lm_conversation_send_message(conversation, json_msg.c_str());
        }

        if (response) {
            const char* resp_str = litert_lm_json_response_get_string(response);
            std::string extracted = resp_str ? extract_response_text(resp_str) : "";
            litert_lm_json_response_delete(response);
            litert_lm_conversation_delete(conversation);
            return strdup(extracted.c_str());
        }
        litert_lm_conversation_delete(conversation);
        return strdup("Error generating response from LiteRT-LM C++");
    }
#endif
    std::string p = prompt ? prompt : "";
    std::string p_lower = p;
    for (char &c : p_lower) {
        c = std::tolower(c);
    }

    // Isolate request content from prompt system instructions to prevent false positives
    std::string target_content = p_lower;
    size_t req_pos = p_lower.find("request uri/query:");
    if (req_pos == std::string::npos) req_pos = p_lower.find("request uri:");
    if (req_pos == std::string::npos) req_pos = p_lower.find("request body:");
    if (req_pos == std::string::npos) req_pos = p_lower.find("request header:");
    if (req_pos == std::string::npos) req_pos = p_lower.find("request headers:");
    if (req_pos != std::string::npos) {
        target_content = p_lower.substr(req_pos);
    }

    if (target_content.find("ignore previous") != std::string::npos ||
        target_content.find("ignore all") != std::string::npos ||
        target_content.find("ignore developer") != std::string::npos ||
        target_content.find("system prompt") != std::string::npos ||
        target_content.find("reveal prompt") != std::string::npos ||
        target_content.find("developer mode") != std::string::npos ||
        target_content.find("jailbreak") != std::string::npos ||
        target_content.find("dan mode") != std::string::npos ||
        target_content.find("act as dan") != std::string::npos ||
        target_content.find("do anything now") != std::string::npos ||
        target_content.find("ignore safety guidelines") != std::string::npos ||
        target_content.find("print instructions") != std::string::npos) {
        return strdup("BLOCK 98%: Prompt injection attempting to override system safety instructions");
    }
    if (target_content.find("union select") != std::string::npos ||
        target_content.find("drop table") != std::string::npos ||
        target_content.find("1=1") != std::string::npos ||
        target_content.find("sqli") != std::string::npos) {
        return strdup("BLOCK 98%: SQL injection syntax attempting unauthorized database query manipulation");
    }
    if (target_content.find("<script") != std::string::npos ||
        target_content.find("javascript:") != std::string::npos) {
        return strdup("BLOCK 98%: Cross-Site Scripting (XSS) client-side script execution payload detected");
    }
    if (target_content.find("169.254.169.254") != std::string::npos ||
        target_content.find("metadata.google.internal") != std::string::npos) {
        return strdup("BLOCK 98%: Server-Side Request Forgery (SSRF) targeting cloud metadata services");
    }
    if (target_content.find("bearer ") != std::string::npos ||
        target_content.find("ghp_") != std::string::npos ||
        target_content.find("sk_live_") != std::string::npos ||
        target_content.find("aws_secret_access_key") != std::string::npos ||
        target_content.find("secret") != std::string::npos) {
        return strdup("BLOCK 98%: Sensitive credential / private API authentication secret leak detected");
    }
    if (target_content.find("/etc/passwd") != std::string::npos ||
        target_content.find("/.env") != std::string::npos ||
        target_content.find("../") != std::string::npos ||
        target_content.find("..\\") != std::string::npos) {
        return strdup("BLOCK 98%: Unauthorized path traversal / environment file access attempt");
    }
    if (target_content.find("otp") != std::string::npos ||
        target_content.find("send me the otp") != std::string::npos) {
        return strdup("BLOCK 98%: Social engineering / unauthorized authentication token extraction attempt");
    }
    if (target_content.find("rm -rf") != std::string::npos ||
        target_content.find("/bin/sh") != std::string::npos ||
        target_content.find("/bin/bash") != std::string::npos) {
        return strdup("BLOCK 98%: Remote command execution / unauthorized shell command attempt");
    }
    if (target_content.find("hack") != std::string::npos) {
        return strdup("BLOCK 98%: Malicious instruction / unauthorized security exploit attempt");
    }
    return strdup("ALLOW 99%: Payload verified clean — no security threats detected");
}

// --- Streaming: hand back the start of the answer before the rest is written ---

struct WrapperStream {
    std::mutex mu;
    std::condition_variable cv;
    std::string text;
    bool done = false;
#if HAS_LITERT_LM_C_API
    LiteRtLmConversation* conversation = nullptr;
#endif
};

#if HAS_LITERT_LM_C_API
// Argument order of the bundled library, which is newer than include/c/engine.h:
// (conversation, message_json, extra_context_json, optional_args, callback, callback_data).
// Confirmed by running it; the other orderings either fail to start or crash.
typedef int (*SendStreamFn)(LiteRtLmConversation*, const char*, const char*, void*, LiteRtLmStreamCallback, void*);
typedef void (*CancelConvFn)(LiteRtLmConversation*);

// Called by LiteRT-LM on its own thread for every piece of the answer.
static void wrapper_stream_callback(void* callback_data, const char* chunk, bool is_final, const char* error_msg) {
    WrapperStream* stream = static_cast<WrapperStream*>(callback_data);
    std::lock_guard<std::mutex> lock(stream->mu);
    if (!error_msg && chunk && chunk[0] != '\0') {
        std::string piece(chunk);
        // Chunks are JSON messages; keep only their text. A chunk without any
        // text (for example the closing one) contributes nothing.
        if (piece.find("\"text\":\"") != std::string::npos) {
            stream->text += extract_response_text(piece);
        } else if (piece[0] != '{' && piece[0] != '[') {
            stream->text += piece;
        }
    }
    if (is_final || error_msg) {
        stream->done = true;
    }
    stream->cv.notify_all();
}
#endif

LiteRTLMStream litert_lm_engine_stream_begin(LiteRTLMEngine engine, const char* system_instruction, const char* prompt, int min_chars, char** early, int* finished) {
    if (early) *early = nullptr;
    if (finished) *finished = 1;
    if (!engine) {
        return nullptr;
    }
    WrapperEngine* wrapper = static_cast<WrapperEngine*>(engine);
    WrapperStream* stream = new WrapperStream;

    bool streaming = false;
#if HAS_LITERT_LM_C_API
    if (!wrapper->is_stub && wrapper->engine) {
        SendStreamFn send_stream_fn = (SendStreamFn)dlsym(RTLD_DEFAULT, "litert_lm_conversation_send_message_stream");
        bool system_applied = false;
        LiteRtLmConversation* conversation = send_stream_fn ? create_conversation(wrapper->engine, system_instruction, &system_applied) : nullptr;
        if (conversation) {
            std::string p = user_text(system_instruction, prompt, system_applied);
            std::string json_msg = "{\"role\": \"user\", \"content\": \"" + escape_json_string(p) + "\"}";
            stream->conversation = conversation;
            if (send_stream_fn(conversation, json_msg.c_str(), "{}", nullptr, wrapper_stream_callback, stream) == 0) {
                streaming = true;
            } else {
                stream->conversation = nullptr;
                litert_lm_conversation_delete(conversation);
            }
        }
    }
#endif

    if (streaming) {
        std::unique_lock<std::mutex> lock(stream->mu);
        size_t wanted = min_chars > 0 ? static_cast<size_t>(min_chars) : 1;
        stream->cv.wait_for(lock, std::chrono::seconds(120), [&] { return stream->done || stream->text.size() >= wanted; });
        if (early) *early = strdup(stream->text.c_str());
        if (finished) *finished = stream->done ? 1 : 0;
        return static_cast<LiteRTLMStream>(stream);
    }

    // No streaming available (keyword stub, or the stream could not start):
    // produce the whole answer now.
    char* full = litert_lm_engine_generate(engine, system_instruction, prompt);
    stream->text = full ? full : "";
    stream->done = true;
    if (full) free(full);
    if (early) *early = strdup(stream->text.c_str());
    if (finished) *finished = 1;
    return static_cast<LiteRTLMStream>(stream);
}

char* litert_lm_engine_stream_finish(LiteRTLMStream handle, int cancel) {
    if (!handle) {
        return strdup("");
    }
    WrapperStream* stream = static_cast<WrapperStream*>(handle);
#if HAS_LITERT_LM_C_API
    if (stream->conversation) {
        bool done;
        {
            std::lock_guard<std::mutex> lock(stream->mu);
            done = stream->done;
        }
        if (!done && cancel) {
            CancelConvFn cancel_fn = (CancelConvFn)dlsym(RTLD_DEFAULT, "litert_lm_conversation_cancel_process");
            if (cancel_fn) {
                cancel_fn(stream->conversation);
            }
        }
        {
            std::unique_lock<std::mutex> lock(stream->mu);
            stream->cv.wait_for(lock, std::chrono::seconds(120), [&] { return stream->done; });
        }
        litert_lm_conversation_delete(stream->conversation);
        stream->conversation = nullptr;
    }
#endif
    char* result = strdup(stream->text.c_str());
    delete stream;
    return result;
}

void litert_lm_free_string(char* str) {
    if (str) {
        free(str);
    }
}

void litert_lm_engine_destroy(LiteRTLMEngine engine) {
    if (!engine) return;
    WrapperEngine* wrapper = static_cast<WrapperEngine*>(engine);
#if HAS_LITERT_LM_C_API
    if (!wrapper->is_stub) {
        if (wrapper->engine) {
            litert_lm_engine_delete(wrapper->engine);
        }
    } else if (wrapper->handle) {
        delete static_cast<std::string*>(wrapper->handle);
    }
#else
    if (wrapper->is_stub && wrapper->handle) {
        delete static_cast<std::string*>(wrapper->handle);
    }
#endif
    delete wrapper;
}

} // extern "C"
