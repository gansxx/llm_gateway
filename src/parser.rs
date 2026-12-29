use std::collections::BTreeMap;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Extracted fields from an incoming LLM request payload.
#[derive(Debug, Clone, Default)]
pub struct ParsedRequestInfo {
    pub model: Option<String>,
    pub is_stream: bool,
    pub is_chat_like: bool,
    pub system_prompt: Option<String>,
    pub first_user_message: Option<String>,
    pub last_user_message: Option<String>,
    pub turn_index: i64,
    pub messages_json: Option<String>,
    pub user_field: Option<String>,
    pub extracted_session_id: Option<String>,
    pub extracted_session_source: Option<String>,
    pub extracted_trace_id: Option<String>,
    pub is_antigravity_protocol: bool,
}

/// Extracted fields from a completed (non-streaming or reassembled streaming) LLM response.
#[derive(Debug, Clone, Default)]
pub struct ParsedResponseInfo {
    pub resolved_model: Option<String>,
    pub assistant_response: Option<String>,
    pub thinking_text: Option<String>,
    pub tool_calls_json: Option<String>,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
    pub cached_tokens: Option<i64>,
    pub cached_output_tokens: Option<i64>,
    pub reasoning_tokens: Option<i64>,
    pub error_message: Option<String>,
    pub extracted_session_id: Option<String>,
    pub extracted_session_source: Option<String>,
    pub extracted_trace_id: Option<String>,
}

/// Token usage breakdown extracted from Antigravity / Gemini `usageMetadata`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AntigravityUsage {
    pub prompt_tokens: Option<i64>,
    pub candidates_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
    pub cached_tokens: Option<i64>,
    pub cached_output_tokens: Option<i64>,
    pub thoughts_tokens: Option<i64>,
}

/// Structured parser output dedicated to Antigravity / Google Cloud Code Assist responses.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AntigravityParsedResponse {
    pub kind: String,
    pub is_sse: bool,
    pub sse_event_count: usize,
    pub model_version: Option<String>,
    pub response_id: Option<String>,
    pub trace_id: Option<String>,
    pub session_id: Option<String>,
    pub session_id_source: Option<String>,
    pub finish_reason: Option<String>,
    pub thinking_text: Option<String>,
    pub assistant_text: Option<String>,
    pub tool_calls: Vec<Value>,
    pub usage: AntigravityUsage,
    pub summary: Option<String>,
    pub details: Option<Value>,
}

const SESSION_ID_KEYS: &[&str] = &[
    "sessionId",
    "session_id",
    "conversationId",
    "conversation_id",
    "cascadeId",
    "cascade_id",
    "trajectoryId",
    "trajectory_id",
    "threadId",
    "thread_id",
    "chatId",
    "chat_id",
    "clientSessionId",
    "client_session_id",
];

/// Extract an explicit session / conversation identifier from common request or response JSON containers.
pub fn extract_session_key_from_json(json: &Value, root_label: &str) -> Option<(String, String)> {
    let mut containers: Vec<(String, &Value)> = vec![(root_label.to_string(), json)];
    let subpaths: &[(&str, &[&str])] = &[
        ("request", &["request"]),
        ("metadata", &["metadata"]),
        ("request.metadata", &["request", "metadata"]),
        ("client_metadata", &["client_metadata"]),
        ("clientMetadata", &["clientMetadata"]),
        ("response", &["response"]),
        ("response.metadata", &["response", "metadata"]),
        ("litellm_metadata", &["litellm_metadata"]),
        ("gateway_metadata", &["gateway_metadata"]),
    ];

    for (label, path) in subpaths {
        let mut cur = json;
        let mut ok = true;
        for seg in *path {
            if let Some(next) = cur.get(*seg) {
                cur = next;
            } else {
                ok = false;
                break;
            }
        }
        if ok && cur.is_object() {
            containers.push(((*label).to_string(), cur));
        }
    }

    for (container_label, obj) in containers {
        for key in SESSION_ID_KEYS {
            if let Some(val) = obj.get(*key).and_then(|v| v.as_str()) {
                let trimmed = val.trim();
                if !trimmed.is_empty() && trimmed != "null" && trimmed != "undefined" {
                    return Some((trimmed.to_string(), format!("{container_label}.{key}")));
                }
            }
        }
    }

    None
}

fn extract_trace_id_from_json(json: &Value) -> Option<String> {
    let containers = [
        Some(json),
        json.get("request"),
        json.get("metadata"),
        json.get("request").and_then(|r| r.get("metadata")),
        json.get("response"),
        json.get("response").and_then(|r| r.get("metadata")),
    ];
    for obj_opt in containers {
        let Some(obj) = obj_opt else { continue };
        for key in ["traceId", "trace_id"] {
            if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

fn extract_model_from_endpoint(endpoint: &str) -> Option<String> {
    // Handles Gemini/Vertex paths like `/v1beta/models/gemini-2.5-pro:streamGenerateContent`
    let path_only = endpoint.split('?').next().unwrap_or(endpoint);
    let idx = path_only.find("/models/")?;
    let rest = &path_only[idx + "/models/".len()..];
    let model_part = rest.split([':', '/']).next()?.trim();
    if model_part.is_empty() {
        None
    } else {
        Some(model_part.to_string())
    }
}

fn extract_gemini_parts(content_obj: &Value) -> (String, String, Vec<Value>, Vec<String>) {
    let mut visible_texts = Vec::new();
    let mut thinking_texts = Vec::new();
    let mut function_calls = Vec::new();
    let mut function_responses = Vec::new();

    if let Some(parts) = content_obj.get("parts").and_then(|v| v.as_array()) {
        for part in parts {
            let is_thought = part.get("thought").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                if !t.is_empty() {
                    if is_thought {
                        thinking_texts.push(t.to_string());
                    } else {
                        visible_texts.push(t.to_string());
                    }
                }
            }
            if let Some(fc) = part.get("functionCall") {
                function_calls.push(fc.clone());
            }
            if let Some(fr) = part.get("functionResponse") {
                let name = fr
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("function");
                function_responses.push(name.to_string());
            }
        }
    } else if let Some(t) = content_obj.get("text").and_then(|v| v.as_str()) {
        if !t.is_empty() {
            visible_texts.push(t.to_string());
        }
    }

    (
        visible_texts.join(""),
        thinking_texts.join(""),
        function_calls,
        function_responses,
    )
}

fn extract_text_from_content(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .filter_map(|item| {
                if let Some(s) = item.as_str() {
                    Some(s.to_string())
                } else if let Some(text) = item.get("text").and_then(|v| v.as_str()) {
                    Some(text.to_string())
                } else if let Some(text) = item.get("content").and_then(|v| v.as_str()) {
                    Some(text.to_string())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(map) => map
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        _ => String::new(),
    }
}

/// Parse OpenAI Chat Completions, OpenAI Responses, OpenAI Embeddings, Anthropic Messages,
/// or Antigravity / Google Cloud Code Assist / Gemini request bodies.
pub fn parse_request_payload(endpoint: &str, body: Option<&Value>) -> ParsedRequestInfo {
    let ep_lower = endpoint.to_ascii_lowercase();
    let endpoint_is_ag = ep_lower.contains("/v1internal")
        || ep_lower.contains("/v1alpha")
        || ep_lower.contains("generatecontent")
        || ep_lower.contains("streamgeneratecontent");

    let Some(json) = body else {
        return ParsedRequestInfo {
            model: extract_model_from_endpoint(endpoint),
            is_stream: ep_lower.contains("streamgeneratecontent") || ep_lower.contains("alt=sse"),
            is_antigravity_protocol: endpoint_is_ag,
            turn_index: 1,
            ..Default::default()
        };
    };

    let model = json
        .get("model")
        .and_then(|v| v.as_str())
        .or_else(|| json.pointer("/request/model").and_then(|v| v.as_str()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| extract_model_from_endpoint(endpoint));

    let is_stream = json.get("stream").and_then(|v| v.as_bool()).unwrap_or(false)
        || ep_lower.contains("streamgeneratecontent")
        || ep_lower.contains("alt=sse");

    let user_field = json
        .get("user")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let is_antigravity_protocol = endpoint_is_ag
        || json.pointer("/request/contents").is_some()
        || json.get("contents").is_some()
        || json.pointer("/metadata/ideType").is_some();

    let mut system_prompt = json
        .get("system")
        .map(extract_text_from_content)
        .filter(|s| !s.is_empty());
    if system_prompt.is_none() {
        system_prompt = json
            .get("instructions")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());
    }
    if system_prompt.is_none() {
        for ptr in [
            "/systemInstruction",
            "/system_instruction",
            "/request/systemInstruction",
            "/request/system_instruction",
        ] {
            if let Some(sys_val) = json.pointer(ptr) {
                let (text, _, _, _) = extract_gemini_parts(sys_val);
                let extracted = if text.is_empty() {
                    extract_text_from_content(sys_val)
                } else {
                    text
                };
                if !extracted.trim().is_empty() {
                    system_prompt = Some(extracted);
                    break;
                }
            }
        }
    }

    let (extracted_session_id, extracted_session_source) =
        match extract_session_key_from_json(json, "body") {
            Some((id, src)) => (Some(id), Some(src)),
            None => (None, None),
        };
    let extracted_trace_id = extract_trace_id_from_json(json);

    let mut first_user_message: Option<String> = None;
    let mut last_user_message: Option<String> = None;
    let mut user_turn_count = 0i64;
    let mut messages_json: Option<String> = None;
    let mut is_chat_like = endpoint.contains("chat/completions")
        || endpoint.contains("messages")
        || endpoint.contains("responses")
        || ep_lower.contains("generatecontent");

    if let Some(messages) = json.get("messages").and_then(|v| v.as_array()) {
        is_chat_like = true;
        messages_json = serde_json::to_string(messages).ok();
        for msg in messages {
            let role = msg.get("role").and_then(|v| v.as_str()).unwrap_or("");
            let content = msg.get("content").map(extract_text_from_content).unwrap_or_default();
            if (role == "system" || role == "developer") && system_prompt.is_none() && !content.is_empty() {
                system_prompt = Some(content);
            } else if role == "user" {
                user_turn_count += 1;
                if first_user_message.is_none() && !content.is_empty() {
                    first_user_message = Some(content.clone());
                }
                if !content.is_empty() {
                    last_user_message = Some(content);
                }
            }
        }
    } else if let Some(contents) = json
        .pointer("/request/contents")
        .or_else(|| json.get("contents"))
        .and_then(|v| v.as_array())
    {
        // Gemini / Antigravity Cloud Code Assist `contents[]`
        is_chat_like = true;
        let mut normalized_msgs = Vec::with_capacity(contents.len());
        for item in contents {
            let role = item.get("role").and_then(|v| v.as_str()).unwrap_or("user");
            let (visible, thinking, fcalls, fresponses) = extract_gemini_parts(item);
            let combined_summary = if !visible.is_empty() {
                visible.clone()
            } else if !fcalls.is_empty() {
                let names: Vec<String> = fcalls
                    .iter()
                    .filter_map(|fc| fc.get("name").and_then(|v| v.as_str()).map(str::to_string))
                    .collect();
                format!("[functionCall: {}]", names.join(", "))
            } else if !fresponses.is_empty() {
                format!("[functionResponse: {}]", fresponses.join(", "))
            } else {
                String::new()
            };

            normalized_msgs.push(json!({
                "role": if role == "model" { "assistant" } else { role },
                "content": combined_summary,
                "thinking": if thinking.is_empty() { Value::Null } else { Value::String(thinking) },
                "tool_calls": if fcalls.is_empty() { Value::Null } else { Value::Array(fcalls) },
            }));

            if (role == "system" || role == "developer")
                && system_prompt.is_none()
                && !visible.is_empty()
            {
                system_prompt = Some(visible);
            } else if role == "user" || role.is_empty() {
                user_turn_count += 1;
                if first_user_message.is_none() && !visible.is_empty() {
                    first_user_message = Some(visible.clone());
                }
                if !visible.is_empty() {
                    last_user_message = Some(visible);
                } else if !fresponses.is_empty() {
                    last_user_message = Some(format!("[functionResponse: {}]", fresponses.join(", ")));
                }
            }
        }
        messages_json = serde_json::to_string(&normalized_msgs).ok();
    } else if let Some(input_val) = json.get("input") {
        // OpenAI Responses API or Embeddings API
        let text = extract_text_from_content(input_val);
        if !text.is_empty() {
            first_user_message = Some(text.clone());
            last_user_message = Some(text);
            user_turn_count = 1;
        }
        messages_json = serde_json::to_string(input_val).ok();
    } else if let Some(prompt_val) = json.get("prompt") {
        let text = extract_text_from_content(prompt_val);
        if !text.is_empty() {
            first_user_message = Some(text.clone());
            last_user_message = Some(text);
            user_turn_count = 1;
        }
    }

    ParsedRequestInfo {
        model,
        is_stream,
        is_chat_like,
        system_prompt,
        first_user_message,
        last_user_message,
        turn_index: user_turn_count.max(1),
        messages_json,
        user_field,
        extracted_session_id,
        extracted_session_source,
        extracted_trace_id,
        is_antigravity_protocol,
    }
}

/// Remove gateway-only metadata keys before forwarding JSON upstream, and optionally inject `stream_options.include_usage`.
pub fn prepare_upstream_body(
    raw_bytes: &[u8],
    endpoint: &str,
    provider_type: &str,
    inject_stream_usage: bool,
) -> Vec<u8> {
    let Ok(mut val) = serde_json::from_slice::<Value>(raw_bytes) else {
        return raw_bytes.to_vec();
    };

    let Some(obj) = val.as_object_mut() else {
        return raw_bytes.to_vec();
    };

    let mut modified = false;
    if obj.remove("litellm_metadata").is_some() {
        modified = true;
    }
    if obj.remove("gateway_metadata").is_some() {
        modified = true;
    }

    let is_stream = obj.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
    if is_stream
        && inject_stream_usage
        && provider_type == "openai_compatible"
        && endpoint.ends_with("chat/completions")
        && !obj.contains_key("stream_options")
    {
        obj.insert("stream_options".to_string(), json!({ "include_usage": true }));
        modified = true;
    }

    if modified {
        serde_json::to_vec(&val).unwrap_or_else(|_| raw_bytes.to_vec())
    } else {
        raw_bytes.to_vec()
    }
}

/// Inject mounted gateway skills into the outgoing request's system instruction / messages
/// across OpenAI, Anthropic, and Gemini/Antigravity formats.
pub fn inject_mounted_skills_into_body(
    raw_bytes: &[u8],
    provider_type: &str,
    skills: &[crate::db::models::SkillRecord],
) -> Vec<u8> {
    if skills.is_empty() || raw_bytes.is_empty() {
        return raw_bytes.to_vec();
    }
    let Ok(mut val) = serde_json::from_slice::<Value>(raw_bytes) else {
        return raw_bytes.to_vec();
    };
    let Some(obj) = val.as_object_mut() else {
        return raw_bytes.to_vec();
    };

    let mut sections = Vec::with_capacity(skills.len());
    for s in skills {
        let mut header = format!("<skill name=\"{}\" version=\"{}\">", s.name, s.version);
        if let Some(ref desc) = s.description {
            if !desc.trim().is_empty() {
                header.push('\n');
                header.push_str(&format!("Description: {}", desc.trim()));
            }
        }
        header.push('\n');
        header.push_str(s.content.trim());
        header.push_str("\n</skill>");
        sections.push(header);
    }
    let skill_block = format!(
        "[Mounted Gateway Skills]\n{}\n[/Mounted Gateway Skills]",
        sections.join("\n\n")
    );

    if provider_type == "anthropic" {
        match obj.get_mut("system") {
            Some(Value::String(s)) => {
                if s.is_empty() {
                    *s = skill_block;
                } else {
                    *s = format!("{s}\n\n{skill_block}");
                }
            }
            Some(Value::Array(arr)) => {
                arr.push(json!({ "type": "text", "text": skill_block }));
            }
            _ => {
                obj.insert("system".to_string(), Value::String(skill_block));
            }
        }
    } else if let Some(Value::Array(messages)) = obj.get_mut("messages") {
        if let Some(first) = messages.first_mut() {
            let role = first.get("role").and_then(|v| v.as_str()).unwrap_or("");
            if role == "system" || role == "developer" {
                match first.get_mut("content") {
                    Some(Value::String(s)) => {
                        if s.is_empty() {
                            *s = skill_block;
                        } else {
                            *s = format!("{s}\n\n{skill_block}");
                        }
                    }
                    Some(Value::Array(arr)) => {
                        arr.push(json!({ "type": "text", "text": skill_block }));
                    }
                    _ => {
                        first
                            .as_object_mut()
                            .map(|m| m.insert("content".to_string(), Value::String(skill_block)));
                    }
                }
            } else {
                messages.insert(0, json!({ "role": "system", "content": skill_block }));
            }
        } else {
            messages.push(json!({ "role": "system", "content": skill_block }));
        }
    } else if let Some(Value::Object(req_obj)) = obj.get_mut("request") {
        if let Some(Value::Object(sys)) = req_obj.get_mut("systemInstruction") {
            if let Some(Value::Array(parts)) = sys.get_mut("parts") {
                parts.push(json!({ "text": skill_block }));
            } else {
                sys.insert("parts".to_string(), json!([{ "text": skill_block }]));
            }
        } else {
            req_obj.insert(
                "systemInstruction".to_string(),
                json!({ "parts": [{ "text": skill_block }] }),
            );
        }
    } else if obj.get("contents").is_some() {
        if let Some(Value::Object(sys)) = obj.get_mut("systemInstruction") {
            if let Some(Value::Array(parts)) = sys.get_mut("parts") {
                parts.push(json!({ "text": skill_block }));
            } else {
                sys.insert("parts".to_string(), json!([{ "text": skill_block }]));
            }
        } else {
            obj.insert(
                "systemInstruction".to_string(),
                json!({ "parts": [{ "text": skill_block }] }),
            );
        }
    } else {
        return raw_bytes.to_vec();
    }

    serde_json::to_vec(&val).unwrap_or_else(|_| raw_bytes.to_vec())
}

fn looks_like_sse(text: &str) -> bool {
    let trimmed = text.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('{') || trimmed.starts_with('[') {
        return false;
    }
    trimmed.starts_with("data:")
        || trimmed.starts_with("event:")
        || trimmed.contains("\ndata:")
}

/// Parse normal JSON, or salvage complete prefix entries when body hit `max_body_log_bytes` (`...[truncated]`).
fn parse_json_or_salvage_truncated(raw: &str) -> Option<(Value, bool)> {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        return Some((v, false));
    }
    let stripped = raw.trim_end().strip_suffix("...[truncated]")?;
    let trimmed = stripped.trim_start();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return None;
    }

    let mut stack: Vec<char> = Vec::new();
    let mut in_str = false;
    let mut escape = false;
    let mut last_safe: Option<(usize, Vec<char>)> = None;

    for (idx, ch) in trimmed.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => stack.push('}'),
            '[' => stack.push(']'),
            '}' | ']' => {
                if stack.last().copied() == Some(ch) {
                    stack.pop();
                    let end = idx + ch.len_utf8();
                    last_safe = Some((end, stack.clone()));
                }
            }
            ',' => {
                // Closing right before a comma preserves all preceding complete object entries / array items.
                last_safe = Some((idx, stack.clone()));
            }
            _ => {}
        }
    }

    let (safe_end, close_stack) = last_safe?;
    let mut repaired = trimmed[..safe_end].to_string();
    for closing in close_stack.into_iter().rev() {
        repaired.push(closing);
    }
    serde_json::from_str::<Value>(&repaired)
        .ok()
        .map(|v| (v, true))
}

/// Parse non-streaming JSON or captured SSE response body across OpenAI, Anthropic,
/// Gemini, and Antigravity Cloud Code Assist response formats.
pub fn parse_response_payload(body_bytes: &[u8], status_code: u16) -> ParsedResponseInfo {
    let raw_text = String::from_utf8_lossy(body_bytes);
    if looks_like_sse(&raw_text) {
        let mut acc = SseStreamAccumulator::new(Instant::now(), body_bytes.len());
        acc.push_chunk(body_bytes);
        let (mut info, _, _) = acc.finalize(false);
        if status_code >= 400 && info.error_message.is_none() {
            info.error_message = Some(format!("HTTP {status_code}"));
        }
        return info;
    }

    let Ok(json) = serde_json::from_slice::<Value>(body_bytes) else {
        let mut info = ParsedResponseInfo::default();
        if status_code >= 400 {
            let text = raw_text.to_string();
            if !text.trim().is_empty() {
                info.error_message = Some(truncate_str(&text, 1000));
            }
        }
        return info;
    };

    let inner = json.get("response").unwrap_or(&json);
    let (extracted_session_id, extracted_session_source) =
        match extract_session_key_from_json(&json, "response") {
            Some((id, src)) => (Some(id), Some(src)),
            None => (None, None),
        };

    let mut info = ParsedResponseInfo {
        resolved_model: inner
            .get("modelVersion")
            .or_else(|| json.get("modelVersion"))
            .or_else(|| inner.get("model"))
            .or_else(|| json.get("model"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        extracted_session_id,
        extracted_session_source,
        extracted_trace_id: extract_trace_id_from_json(&json),
        ..Default::default()
    };

    if status_code >= 400 {
        if let Some(msg) = json
            .get("error")
            .and_then(|e| e.get("message").or(Some(e)))
            .and_then(|v| v.as_str())
        {
            info.error_message = Some(msg.to_string());
        } else if let Some(msg) = json.get("message").and_then(|v| v.as_str()) {
            info.error_message = Some(msg.to_string());
        } else {
            info.error_message = Some(format!("HTTP {status_code}"));
        }
    }

    // OpenAI Chat Completions: choices[0].message
    if let Some(choices) = json.get("choices").and_then(|v| v.as_array()) {
        if let Some(first) = choices.first() {
            if let Some(msg) = first.get("message") {
                let content = msg.get("content").map(extract_text_from_content).unwrap_or_default();
                if !content.is_empty() {
                    info.assistant_response = Some(content);
                }
                if let Some(tc) = msg.get("tool_calls").filter(|v| !v.is_null()) {
                    info.tool_calls_json = serde_json::to_string(tc).ok();
                }
            } else if let Some(text) = first.get("text").and_then(|v| v.as_str()) {
                info.assistant_response = Some(text.to_string());
            }
        }
    }

    // Anthropic Messages: content[]
    if info.assistant_response.is_none() {
        if let Some(content_arr) = json.get("content").and_then(|v| v.as_array()) {
            let mut texts = Vec::new();
            let mut tool_uses = Vec::new();
            for block in content_arr {
                match block.get("type").and_then(|v| v.as_str()) {
                    Some("text") => {
                        if let Some(t) = block.get("text").and_then(|v| v.as_str()) {
                            texts.push(t.to_string());
                        }
                    }
                    Some("tool_use") => tool_uses.push(block.clone()),
                    _ => {}
                }
            }
            if !texts.is_empty() {
                info.assistant_response = Some(texts.join(""));
            }
            if !tool_uses.is_empty() {
                info.tool_calls_json = serde_json::to_string(&tool_uses).ok();
            }
        }
    }

    // Gemini / Antigravity Cloud Code Assist: candidates[0].content.parts[]
    if info.assistant_response.is_none() {
        if let Some(candidates) = inner.get("candidates").and_then(|v| v.as_array()) {
            if let Some(first) = candidates.first() {
                if let Some(content_obj) = first.get("content") {
                    let (visible, thinking, fcalls, _) = extract_gemini_parts(content_obj);
                    if !thinking.is_empty() {
                        info.thinking_text = Some(thinking);
                    }
                    if !visible.is_empty() {
                        info.assistant_response = Some(visible);
                    }
                    if !fcalls.is_empty() {
                        let normalized: Vec<Value> = fcalls
                            .into_iter()
                            .map(|fc| {
                                let name = fc.get("name").and_then(|v| v.as_str()).unwrap_or("function");
                                let args = fc.get("args").cloned().unwrap_or(Value::Null);
                                json!({
                                    "id": fc.get("id").cloned().unwrap_or(Value::Null),
                                    "type": "function",
                                    "function": {
                                        "name": name,
                                        "arguments": serde_json::to_string(&args).unwrap_or_else(|_| "{}".to_string())
                                    }
                                })
                            })
                            .collect();
                        info.tool_calls_json = serde_json::to_string(&normalized).ok();
                    }
                }
            }
        }
    }

    // OpenAI Responses API: output_text or output[]
    if info.assistant_response.is_none() {
        if let Some(out_text) = json.get("output_text").and_then(|v| v.as_str()) {
            info.assistant_response = Some(out_text.to_string());
        } else if let Some(out_arr) = json.get("output").and_then(|v| v.as_array()) {
            let mut texts = Vec::new();
            for item in out_arr {
                if let Some(content) = item.get("content").and_then(|v| v.as_array()) {
                    for c in content {
                        if let Some(t) = c.get("text").and_then(|v| v.as_str()) {
                            texts.push(t.to_string());
                        }
                    }
                }
            }
            if !texts.is_empty() {
                info.assistant_response = Some(texts.join(""));
            }
        }
    }

    // Token usage extraction (OpenAI + Anthropic + Responses + Gemini/Antigravity usageMetadata)
    if let Some(usage) = json
        .get("usage")
        .or_else(|| inner.get("usageMetadata"))
        .or_else(|| json.get("usageMetadata"))
    {
        apply_usage_object(usage, &mut info);
    }

    info
}

fn apply_usage_object(usage: &Value, info: &mut ParsedResponseInfo) {
    let prompt = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))
        .or_else(|| usage.get("promptTokenCount"))
        .and_then(|v| v.as_i64());
    let completion = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))
        .or_else(|| usage.get("candidatesTokenCount"))
        .and_then(|v| v.as_i64());
    let total = usage
        .get("total_tokens")
        .or_else(|| usage.get("totalTokenCount"))
        .and_then(|v| v.as_i64());

    if prompt.is_some() {
        info.prompt_tokens = prompt;
    }
    if completion.is_some() {
        info.completion_tokens = completion;
    }
    if total.is_some() {
        info.total_tokens = total;
    } else if info.prompt_tokens.is_some() || info.completion_tokens.is_some() {
        info.total_tokens = Some(info.prompt_tokens.unwrap_or(0) + info.completion_tokens.unwrap_or(0));
    }

    if let Some(cached) = usage
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .or_else(|| usage.get("cache_read_input_tokens"))
        .or_else(|| usage.get("cachedContentTokenCount"))
        .and_then(|v| v.as_i64())
    {
        info.cached_tokens = Some(cached);
    }

    if let Some(cached_out) = usage
        .get("completion_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .or_else(|| usage.get("output_tokens_details").and_then(|d| d.get("cached_tokens")))
        .or_else(|| usage.get("cache_creation_input_tokens"))
        .or_else(|| usage.get("cachedOutputTokenCount"))
        .and_then(|v| v.as_i64())
    {
        info.cached_output_tokens = Some(cached_out);
    }

    if let Some(reasoning) = usage
        .get("completion_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .or_else(|| usage.get("thoughtsTokenCount"))
        .and_then(|v| v.as_i64())
    {
        info.reasoning_tokens = Some(reasoning);
    }
}

#[derive(Default)]
struct ToolCallPartial {
    id: Option<String>,
    call_type: Option<String>,
    name: String,
    arguments: String,
}

/// Real-time stateful SSE parser that reassembles streamed LLM output, tool calls, TTFT, and token usage.
pub struct SseStreamAccumulator {
    start_instant: Instant,
    ttft_ms: Option<i64>,
    line_buffer: String,
    resolved_model: Option<String>,
    text_buf: String,
    thinking_buf: String,
    tool_calls: BTreeMap<usize, ToolCallPartial>,
    next_tool_idx: usize,
    prompt_tokens: Option<i64>,
    completion_tokens: Option<i64>,
    total_tokens: Option<i64>,
    cached_tokens: Option<i64>,
    cached_output_tokens: Option<i64>,
    reasoning_tokens: Option<i64>,
    error_message: Option<String>,
    extracted_session_id: Option<String>,
    extracted_session_source: Option<String>,
    extracted_trace_id: Option<String>,
    raw_sse_bytes: Vec<u8>,
    max_raw_bytes: usize,
}

impl SseStreamAccumulator {
    pub fn new(start_instant: Instant, max_raw_bytes: usize) -> Self {
        Self {
            start_instant,
            ttft_ms: None,
            line_buffer: String::new(),
            resolved_model: None,
            text_buf: String::new(),
            thinking_buf: String::new(),
            tool_calls: BTreeMap::new(),
            next_tool_idx: 0,
            prompt_tokens: None,
            completion_tokens: None,
            total_tokens: None,
            cached_tokens: None,
            cached_output_tokens: None,
            reasoning_tokens: None,
            error_message: None,
            extracted_session_id: None,
            extracted_session_source: None,
            extracted_trace_id: None,
            raw_sse_bytes: Vec::new(),
            max_raw_bytes,
        }
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) {
        if self.raw_sse_bytes.len() < self.max_raw_bytes {
            let remaining = self.max_raw_bytes - self.raw_sse_bytes.len();
            let take = remaining.min(chunk.len());
            self.raw_sse_bytes.extend_from_slice(&chunk[..take]);
        }

        let text = String::from_utf8_lossy(chunk);
        self.line_buffer.push_str(&text);

        while let Some(pos) = self.line_buffer.find('\n') {
            let line = self.line_buffer[..pos].trim_end_matches('\r').to_string();
            self.line_buffer.drain(..=pos);
            self.process_line(&line);
        }
    }

    fn mark_first_token(&mut self) {
        if self.ttft_ms.is_none() {
            self.ttft_ms = Some(self.start_instant.elapsed().as_millis() as i64);
        }
    }

    fn apply_usage_from_val(&mut self, usage: &Value) {
        let mut tmp = ParsedResponseInfo::default();
        apply_usage_object(usage, &mut tmp);
        if tmp.prompt_tokens.is_some() {
            self.prompt_tokens = tmp.prompt_tokens;
        }
        if tmp.completion_tokens.is_some() {
            self.completion_tokens = tmp.completion_tokens;
        }
        if tmp.total_tokens.is_some() {
            self.total_tokens = tmp.total_tokens;
        }
        if tmp.cached_tokens.is_some() {
            self.cached_tokens = tmp.cached_tokens;
        }
        if tmp.cached_output_tokens.is_some() {
            self.cached_output_tokens = tmp.cached_output_tokens;
        }
        if tmp.reasoning_tokens.is_some() {
            self.reasoning_tokens = tmp.reasoning_tokens;
        }
    }

    fn process_line(&mut self, line: &str) {
        let trimmed = line.trim();
        if !trimmed.starts_with("data:") {
            return;
        }
        let payload = trimmed.trim_start_matches("data:").trim();
        if payload.is_empty() || payload == "[DONE]" {
            return;
        }

        let Ok(json) = serde_json::from_str::<Value>(payload) else {
            return;
        };

        let inner = json.get("response").unwrap_or(&json);

        if let Some(m) = inner
            .get("modelVersion")
            .or_else(|| json.get("modelVersion"))
            .or_else(|| inner.get("model"))
            .or_else(|| json.get("model"))
            .and_then(|v| v.as_str())
        {
            self.resolved_model = Some(m.to_string());
        }

        if self.extracted_trace_id.is_none() {
            if let Some(t) = extract_trace_id_from_json(&json) {
                self.extracted_trace_id = Some(t);
            }
        }
        if self.extracted_session_id.is_none() {
            if let Some((sid, src)) = extract_session_key_from_json(&json, "response") {
                self.extracted_session_id = Some(sid);
                self.extracted_session_source = Some(src);
            }
        }

        // Handle error inside SSE
        if let Some(err) = json.get("error") {
            if let Some(msg) = err.get("message").and_then(|v| v.as_str()) {
                self.error_message = Some(msg.to_string());
            }
        }

        // OpenAI Chat Completions delta
        if let Some(choices) = json.get("choices").and_then(|v| v.as_array()) {
            if let Some(first) = choices.first() {
                if let Some(delta) = first.get("delta") {
                    if let Some(content) = delta.get("content").and_then(|v| v.as_str()) {
                        if !content.is_empty() {
                            self.mark_first_token();
                            self.text_buf.push_str(content);
                        }
                    }
                    if let Some(tcs) = delta.get("tool_calls").and_then(|v| v.as_array()) {
                        for (fallback_idx, tc) in tcs.iter().enumerate() {
                            self.mark_first_token();
                            let idx = tc
                                .get("index")
                                .and_then(|v| v.as_u64())
                                .map(|i| i as usize)
                                .unwrap_or(fallback_idx);
                            self.next_tool_idx = self.next_tool_idx.max(idx + 1);
                            let entry = self.tool_calls.entry(idx).or_default();
                            if let Some(id) = tc.get("id").and_then(|v| v.as_str()) {
                                entry.id = Some(id.to_string());
                            }
                            if let Some(ct) = tc.get("type").and_then(|v| v.as_str()) {
                                entry.call_type = Some(ct.to_string());
                            }
                            if let Some(func) = tc.get("function") {
                                if let Some(name) = func.get("name").and_then(|v| v.as_str()) {
                                    entry.name.push_str(name);
                                }
                                if let Some(args) = func.get("arguments").and_then(|v| v.as_str()) {
                                    entry.arguments.push_str(args);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Gemini / Antigravity Cloud Code Assist SSE delta
        if let Some(candidates) = inner.get("candidates").and_then(|v| v.as_array()) {
            if let Some(first) = candidates.first() {
                if let Some(content_obj) = first.get("content") {
                    let (visible, thinking, fcalls, _) = extract_gemini_parts(content_obj);
                    if !thinking.is_empty() {
                        self.mark_first_token();
                        self.thinking_buf.push_str(&thinking);
                    }
                    if !visible.is_empty() {
                        self.mark_first_token();
                        self.text_buf.push_str(&visible);
                    }
                    for fc in fcalls {
                        self.mark_first_token();
                        let idx = self.next_tool_idx;
                        self.next_tool_idx += 1;
                        let name = fc.get("name").and_then(|v| v.as_str()).unwrap_or("function");
                        let args = fc.get("args").cloned().unwrap_or(Value::Null);
                        let entry = self.tool_calls.entry(idx).or_default();
                        entry.id = fc.get("id").and_then(|v| v.as_str()).map(str::to_string);
                        entry.call_type = Some("function".to_string());
                        entry.name = name.to_string();
                        entry.arguments =
                            serde_json::to_string(&args).unwrap_or_else(|_| "{}".to_string());
                    }
                }
            }
        }

        // OpenAI / Gemini usageMetadata chunk
        if let Some(usage) = json
            .get("usage")
            .or_else(|| inner.get("usageMetadata"))
            .or_else(|| json.get("usageMetadata"))
            .filter(|v| !v.is_null())
        {
            self.apply_usage_from_val(usage);
        }

        // Anthropic SSE events
        if let Some(ev_type) = json.get("type").and_then(|v| v.as_str()) {
            match ev_type {
                "message_start" => {
                    if let Some(msg) = json.get("message") {
                        if let Some(m) = msg.get("model").and_then(|v| v.as_str()) {
                            self.resolved_model = Some(m.to_string());
                        }
                        if let Some(usage) = msg.get("usage") {
                            self.apply_usage_from_val(usage);
                        }
                    }
                }
                "content_block_start" => {
                    if let Some(block) = json.get("content_block") {
                        if block.get("type").and_then(|v| v.as_str()) == Some("tool_use") {
                            let idx = json
                                .get("index")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0) as usize;
                            self.next_tool_idx = self.next_tool_idx.max(idx + 1);
                            let entry = self.tool_calls.entry(idx).or_default();
                            entry.id = block.get("id").and_then(|v| v.as_str()).map(str::to_string);
                            entry.call_type = Some("tool_use".to_string());
                            if let Some(name) = block.get("name").and_then(|v| v.as_str()) {
                                entry.name = name.to_string();
                            }
                        }
                    }
                }
                "content_block_delta" => {
                    if let Some(delta) = json.get("delta") {
                        match delta.get("type").and_then(|v| v.as_str()) {
                            Some("text_delta") => {
                                if let Some(t) = delta.get("text").and_then(|v| v.as_str()) {
                                    if !t.is_empty() {
                                        self.mark_first_token();
                                        self.text_buf.push_str(t);
                                    }
                                }
                            }
                            Some("input_json_delta") => {
                                if let Some(pj) = delta.get("partial_json").and_then(|v| v.as_str()) {
                                    self.mark_first_token();
                                    let idx = json
                                        .get("index")
                                        .and_then(|v| v.as_u64())
                                        .unwrap_or(0) as usize;
                                    self.tool_calls.entry(idx).or_default().arguments.push_str(pj);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "message_delta" => {
                    if let Some(usage) = json.get("usage") {
                        if let Some(out) = usage.get("output_tokens").and_then(|v| v.as_i64()) {
                            self.completion_tokens = Some(out);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    pub fn finalize(mut self, store_response_body: bool) -> (ParsedResponseInfo, Option<i64>, Option<String>) {
        if !self.line_buffer.trim().is_empty() {
            let leftover = std::mem::take(&mut self.line_buffer);
            self.process_line(&leftover);
        }

        let tool_calls_json = if self.tool_calls.is_empty() {
            None
        } else {
            let list: Vec<Value> = self
                .tool_calls
                .into_values()
                .map(|tc| {
                    json!({
                        "id": tc.id,
                        "type": tc.call_type.unwrap_or_else(|| "function".to_string()),
                        "function": {
                            "name": tc.name,
                            "arguments": tc.arguments
                        }
                    })
                })
                .collect();
            serde_json::to_string(&list).ok()
        };

        let total_tokens = self.total_tokens.or_else(|| {
            if self.prompt_tokens.is_some() || self.completion_tokens.is_some() {
                Some(self.prompt_tokens.unwrap_or(0) + self.completion_tokens.unwrap_or(0))
            } else {
                None
            }
        });

        let info = ParsedResponseInfo {
            resolved_model: self.resolved_model,
            assistant_response: if self.text_buf.is_empty() {
                None
            } else {
                Some(self.text_buf)
            },
            thinking_text: if self.thinking_buf.is_empty() {
                None
            } else {
                Some(self.thinking_buf)
            },
            tool_calls_json,
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
            total_tokens,
            cached_tokens: self.cached_tokens,
            cached_output_tokens: self.cached_output_tokens,
            reasoning_tokens: self.reasoning_tokens,
            error_message: self.error_message,
            extracted_session_id: self.extracted_session_id,
            extracted_session_source: self.extracted_session_source,
            extracted_trace_id: self.extracted_trace_id,
        };

        let raw_body = if store_response_body && !self.raw_sse_bytes.is_empty() {
            Some(String::from_utf8_lossy(&self.raw_sse_bytes).to_string())
        } else {
            None
        };

        (info, self.ttft_ms, raw_body)
    }
}

/// Dedicated Antigravity / Google Cloud Code Assist response parser producing rich structured
/// output for both LLM generation streams (`streamGenerateContent`/`generateContent`) and
/// Antigravity control endpoints (`fetchAvailableModels`, `loadCodeAssist`, `fetchConfig`,
/// `getMendelFlags`, `cascadeNuxes`, `fetchUserInfo`).
pub fn parse_antigravity_response(
    endpoint: &str,
    provider: &str,
    body_opt: Option<&str>,
) -> Option<AntigravityParsedResponse> {
    let raw = body_opt?.trim();
    if raw.is_empty() {
        return None;
    }

    let ep_lower = endpoint.to_ascii_lowercase();
    let prov_lower = provider.to_ascii_lowercase();
    let is_ag_hint = ep_lower.contains("/v1internal")
        || ep_lower.contains("/v1alpha")
        || ep_lower.contains("generatecontent")
        || ep_lower.contains("/oauth2/")
        || prov_lower.contains("antigravity")
        || prov_lower.contains("gemini");

    let is_sse = looks_like_sse(raw);

    // 1. Parse frames (SSE or single JSON, with truncated-body salvage)
    let mut was_truncated = false;
    let frames: Vec<Value> = if is_sse {
        raw.lines()
            .filter_map(|line| {
                let t = line.trim();
                let payload = t.strip_prefix("data:")?.trim();
                if payload.is_empty() || payload == "[DONE]" {
                    return None;
                }
                serde_json::from_str::<Value>(payload).ok()
            })
            .collect()
    } else if let Some((v, trunc)) = parse_json_or_salvage_truncated(raw) {
        was_truncated = trunc;
        vec![v]
    } else {
        return None;
    };

    if frames.is_empty() {
        return None;
    }

    let first = &frames[0];
    let first_inner = first.get("response").unwrap_or(first);

    // 2. Detect generateContent / streamGenerateContent
    let is_generate_content = ep_lower.contains("generatecontent")
        || frames.iter().any(|f| {
            let inner = f.get("response").unwrap_or(f);
            inner.get("candidates").is_some() || inner.get("usageMetadata").is_some()
        });

    if is_generate_content {
        let mut thinking_buf = String::new();
        let mut text_buf = String::new();
        let mut tool_calls = Vec::new();
        let mut model_version = None;
        let mut response_id = None;
        let mut trace_id = None;
        let mut session_id = None;
        let mut session_id_source = None;
        let mut finish_reason = None;
        let mut usage = AntigravityUsage::default();

        for frame in &frames {
            let inner = frame.get("response").unwrap_or(frame);
            if let Some(m) = inner
                .get("modelVersion")
                .or_else(|| frame.get("modelVersion"))
                .or_else(|| inner.get("model"))
                .and_then(|v| v.as_str())
            {
                model_version = Some(m.to_string());
            }
            if let Some(rid) = inner
                .get("responseId")
                .or_else(|| frame.get("responseId"))
                .and_then(|v| v.as_str())
            {
                response_id = Some(rid.to_string());
            }
            if trace_id.is_none() {
                trace_id = extract_trace_id_from_json(frame);
            }
            if session_id.is_none() {
                if let Some((sid, src)) = extract_session_key_from_json(frame, "response") {
                    session_id = Some(sid);
                    session_id_source = Some(src);
                }
            }
            if let Some(candidates) = inner.get("candidates").and_then(|v| v.as_array()) {
                if let Some(cand) = candidates.first() {
                    if let Some(fr) = cand.get("finishReason").and_then(|v| v.as_str()) {
                        finish_reason = Some(fr.to_string());
                    }
                    if let Some(content) = cand.get("content") {
                        let (visible, thinking, fcalls, _) = extract_gemini_parts(content);
                        thinking_buf.push_str(&thinking);
                        text_buf.push_str(&visible);
                        for fc in fcalls {
                            tool_calls.push(fc);
                        }
                    }
                }
            }
            if let Some(um) = inner
                .get("usageMetadata")
                .or_else(|| frame.get("usageMetadata"))
            {
                if let Some(v) = um.get("promptTokenCount").and_then(|v| v.as_i64()) {
                    usage.prompt_tokens = Some(v);
                }
                if let Some(v) = um.get("candidatesTokenCount").and_then(|v| v.as_i64()) {
                    usage.candidates_tokens = Some(v);
                }
                if let Some(v) = um.get("totalTokenCount").and_then(|v| v.as_i64()) {
                    usage.total_tokens = Some(v);
                }
                if let Some(v) = um.get("cachedContentTokenCount").and_then(|v| v.as_i64()) {
                    usage.cached_tokens = Some(v);
                }
                if let Some(v) = um.get("cachedOutputTokenCount").and_then(|v| v.as_i64()) {
                    usage.cached_output_tokens = Some(v);
                }
                if let Some(v) = um.get("thoughtsTokenCount").and_then(|v| v.as_i64()) {
                    usage.thoughts_tokens = Some(v);
                }
            }
        }

        let summary = if !text_buf.is_empty() {
            Some(truncate_str(&text_buf, 160))
        } else if !tool_calls.is_empty() {
            let names: Vec<String> = tool_calls
                .iter()
                .filter_map(|tc| tc.get("name").and_then(|v| v.as_str()).map(str::to_string))
                .collect();
            Some(format!("Function calls: {}", names.join(", ")))
        } else if !thinking_buf.is_empty() {
            Some(format!("[Thinking] {}", truncate_str(&thinking_buf, 140)))
        } else {
            None
        };

        return Some(AntigravityParsedResponse {
            kind: "generate_content".to_string(),
            is_sse,
            sse_event_count: frames.len(),
            model_version,
            response_id,
            trace_id,
            session_id,
            session_id_source,
            finish_reason,
            thinking_text: (!thinking_buf.is_empty()).then_some(thinking_buf),
            assistant_text: (!text_buf.is_empty()).then_some(text_buf),
            tool_calls,
            usage,
            summary,
            details: None,
        });
    }

    // 3. `fetchAvailableModels`
    if ep_lower.contains("fetchavailablemodels") || first_inner.get("models").and_then(|v| v.as_object()).is_some() {
        if let Some(models_obj) = first_inner.get("models").and_then(|v| v.as_object()) {
            let mut models = Vec::with_capacity(models_obj.len());
            let mut recommended_names = Vec::new();
            for (id, info) in models_obj {
                let display = info
                    .get("displayName")
                    .and_then(|v| v.as_str())
                    .unwrap_or(id.as_str())
                    .to_string();
                let recommended = info.get("recommended").and_then(|v| v.as_bool()).unwrap_or(false);
                if recommended {
                    recommended_names.push(display.clone());
                }
                let quota = info.get("quotaInfo");
                models.push(json!({
                    "id": id,
                    "display_name": display,
                    "model_placeholder": info.get("model").and_then(|v| v.as_str()),
                    "api_provider": info.get("apiProvider").and_then(|v| v.as_str()),
                    "model_provider": info.get("modelProvider").and_then(|v| v.as_str()),
                    "recommended": recommended,
                    "supports_thinking": info.get("supportsThinking").and_then(|v| v.as_bool()).unwrap_or(false),
                    "supports_images": info.get("supportsImages").and_then(|v| v.as_bool()).unwrap_or(false),
                    "max_tokens": info.get("maxTokens").and_then(|v| v.as_i64()),
                    "max_output_tokens": info.get("maxOutputTokens").and_then(|v| v.as_i64()),
                    "remaining_fraction": quota.and_then(|q| q.get("remainingFraction")).and_then(|v| v.as_f64()),
                    "reset_time": quota.and_then(|q| q.get("resetTime")).and_then(|v| v.as_str()),
                }));
            }
            models.sort_by(|a, b| {
                let ra = a.get("recommended").and_then(|v| v.as_bool()).unwrap_or(false);
                let rb = b.get("recommended").and_then(|v| v.as_bool()).unwrap_or(false);
                rb.cmp(&ra).then_with(|| {
                    a.get("id")
                        .and_then(|v| v.as_str())
                        .cmp(&b.get("id").and_then(|v| v.as_str()))
                })
            });
            let rec_text = if recommended_names.is_empty() {
                "无".to_string()
            } else {
                recommended_names.into_iter().take(4).collect::<Vec<_>>().join(", ")
            };
            let summary = format!(
                "可用模型 {} 个 (推荐: {}){}",
                models.len(),
                rec_text,
                if was_truncated { " [日志达到上限已截断，已解析完整前缀]" } else { "" }
            );
            return Some(AntigravityParsedResponse {
                kind: "available_models".to_string(),
                is_sse: false,
                sse_event_count: 1,
                trace_id: extract_trace_id_from_json(first),
                summary: Some(summary),
                details: Some(json!({ "models": models })),
                ..Default::default()
            });
        }
    }

    // 4. `loadCodeAssist`
    if ep_lower.contains("loadcodeassist") || first_inner.get("currentTier").is_some() {
        let tier_name = first_inner
            .pointer("/currentTier/name")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown");
        let tier_id = first_inner
            .pointer("/currentTier/id")
            .and_then(|v| v.as_str())
            .unwrap_or("-");
        let project = first_inner
            .get("cloudaicompanionProject")
            .and_then(|v| v.as_str())
            .unwrap_or("-");
        let summary = format!("CodeAssist Tier: {tier_name} ({tier_id}) · Project: {project}");
        return Some(AntigravityParsedResponse {
            kind: "load_code_assist".to_string(),
            is_sse: false,
            sse_event_count: 1,
            trace_id: extract_trace_id_from_json(first),
            summary: Some(summary),
            details: Some(json!({
                "current_tier": first_inner.get("currentTier").cloned().unwrap_or(Value::Null),
                "paid_tier": first_inner.get("paidTier").cloned().unwrap_or(Value::Null),
                "project": project,
                "allowed_tiers": first_inner.get("allowedTiers").cloned().unwrap_or(Value::Null),
            })),
            ..Default::default()
        });
    }

    // 5. `getMendelFlags`
    if ep_lower.contains("getmendelflags") || first_inner.pointer("/experimentConfig/experiments").is_some() {
        let exps = first_inner
            .pointer("/experimentConfig/experiments")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let disabled_cnt = exps
            .iter()
            .filter(|e| e.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false))
            .count();
        let enabled_cnt = exps.len().saturating_sub(disabled_cnt);
        let sample: Vec<Value> = exps
            .iter()
            .take(50)
            .map(|e| {
                json!({
                    "key": e.get("keyString").and_then(|v| v.as_str()).unwrap_or("-"),
                    "disabled": e.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false),
                    "source": e.get("source").and_then(|v| v.as_str()).unwrap_or("-"),
                    "has_string": e.get("string").is_some(),
                })
            })
            .collect();
        let summary = format!(
            "Mendel 实验开关: 共 {} 项 (启用 {} / 禁用 {})",
            exps.len(),
            enabled_cnt,
            disabled_cnt
        );
        return Some(AntigravityParsedResponse {
            kind: "mendel_flags".to_string(),
            is_sse: false,
            sse_event_count: 1,
            trace_id: extract_trace_id_from_json(first),
            summary: Some(summary),
            details: Some(json!({
                "total_count": exps.len(),
                "enabled_count": enabled_cnt,
                "disabled_count": disabled_cnt,
                "experiments_preview": sample,
            })),
            ..Default::default()
        });
    }

    // 6. `fetchConfig`
    if ep_lower.contains("fetchconfig") || first_inner.pointer("/experimentConfig/enabledExperimentIds").is_some() {
        let exp_ids = first_inner
            .pointer("/experimentConfig/enabledExperimentIds")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let top_keys: Vec<String> = first_inner
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let summary = format!("配置拉取: {exp_ids} 个启用的 Experiment ID");
        return Some(AntigravityParsedResponse {
            kind: "fetch_config".to_string(),
            is_sse: false,
            sse_event_count: 1,
            trace_id: extract_trace_id_from_json(first),
            summary: Some(summary),
            details: Some(json!({
                "enabled_experiment_ids_count": exp_ids,
                "top_level_keys": top_keys,
            })),
            ..Default::default()
        });
    }

    // 7. `cascadeNuxes`
    if ep_lower.contains("cascadenuxes") || first_inner.get("cascadeNuxes").is_some() {
        let nuxes = first_inner
            .get("cascadeNuxes")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let items: Vec<Value> = nuxes
            .iter()
            .map(|n| {
                json!({
                    "uid": n.get("uid").cloned().unwrap_or(Value::Null),
                    "title": n.get("title").and_then(|v| v.as_str()).unwrap_or("-"),
                    "location": n.get("location").and_then(|v| v.as_str()).unwrap_or("-"),
                    "priority": n.get("priority").and_then(|v| v.as_i64()),
                    "body": n.get("body").and_then(|v| v.as_str()),
                })
            })
            .collect();
        let summary = format!("Cascade NUX 公告: {} 条", items.len());
        return Some(AntigravityParsedResponse {
            kind: "cascade_nuxes".to_string(),
            is_sse: false,
            sse_event_count: 1,
            summary: Some(summary),
            details: Some(json!({ "items": items })),
            ..Default::default()
        });
    }

    // 8. `fetchUserInfo` / `oauth2/v2/userinfo`
    if ep_lower.contains("fetchuserinfo") || ep_lower.contains("userinfo") || first_inner.get("regionCode").is_some() {
        let email = first_inner.get("email").and_then(|v| v.as_str());
        let region = first_inner.get("regionCode").and_then(|v| v.as_str());
        let name = first_inner.get("name").and_then(|v| v.as_str());
        let summary = if let Some(em) = email {
            format!("用户信息: {em}")
        } else if let Some(reg) = region {
            format!("用户区域: {reg}")
        } else {
            "用户信息响应".to_string()
        };
        return Some(AntigravityParsedResponse {
            kind: "user_info".to_string(),
            is_sse: false,
            sse_event_count: 1,
            summary: Some(summary),
            details: Some(json!({
                "email": email,
                "name": name,
                "region_code": region,
                "raw": first_inner,
            })),
            ..Default::default()
        });
    }

    // 9. Generic Antigravity JSON endpoint fallback (e.g. listConversations, listTriggers)
    if is_ag_hint {
        let session_match = extract_session_key_from_json(first, "response");
        let keys: Vec<String> = first_inner
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let summary = if keys.is_empty() {
            format!("Antigravity 空 JSON 响应 ({endpoint})")
        } else {
            format!("Antigravity 响应字段: {}", keys.join(", "))
        };
        return Some(AntigravityParsedResponse {
            kind: "generic_antigravity".to_string(),
            is_sse: false,
            sse_event_count: 1,
            trace_id: extract_trace_id_from_json(first),
            session_id: session_match.as_ref().map(|(s, _)| s.clone()),
            session_id_source: session_match.map(|(_, src)| src),
            summary: Some(summary),
            details: Some(first_inner.clone()),
            ..Default::default()
        });
    }

    None
}

/// Truncate UTF-8 string cleanly by byte limit.
pub fn truncate_bytes_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &input[..end])
}

fn truncate_str(input: &str, max_chars: usize) -> String {
    let mut iter = input.chars();
    let head: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}
