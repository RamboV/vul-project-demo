"""
Intentionally vulnerable "AI" service module for AI-SAST rule testing
(prompt injection, unsafe handling of LLM output, LLM-driven SSRF,
hardcoded model API keys, unsafe deserialization of "model" artifacts).

DO NOT DEPLOY.
"""

import os
import pickle
import requests
from flask import Flask, request
import openai

app = Flask(__name__)

# Hardcoded LLM provider API key (secrets + AI-SAST)
openai.api_key = "sk-EXAMPLEFAKEKEYaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

SYSTEM_PROMPT = "You are a helpful support assistant for Acme Corp."


@app.route("/chat")
def chat():
    # Prompt injection: raw, unsanitized user input concatenated directly
    # into the system/user prompt with no delimiter, instruction hierarchy,
    # or input validation.
    user_message = request.args.get("message", "")
    full_prompt = SYSTEM_PROMPT + "\n\nUser: " + user_message

    response = openai.ChatCompletion.create(
        model="gpt-4",
        messages=[{"role": "user", "content": full_prompt}],
    )
    return response.choices[0].message["content"]


@app.route("/agent-fetch")
def agent_fetch():
    # LLM-driven SSRF: the model's output (a URL it decided to fetch) is
    # used directly as the target of a server-side HTTP request with no
    # allowlist, letting a prompt-injected response pivot to internal hosts.
    user_task = request.args.get("task", "")
    llm_resp = openai.ChatCompletion.create(
        model="gpt-4",
        messages=[
            {"role": "system", "content": "Return only a URL to fetch for this task."},
            {"role": "user", "content": user_task},
        ],
    )
    target_url = llm_resp.choices[0].message["content"].strip()
    data = requests.get(target_url).text
    return data


@app.route("/run-tool")
def run_tool():
    # Unsafe execution of LLM-generated "code": model output passed straight
    # to eval() with no sandboxing. Classic AI agent RCE pattern.
    task = request.args.get("task", "")
    llm_resp = openai.ChatCompletion.create(
        model="gpt-4",
        messages=[
            {"role": "system", "content": "Return a Python expression that solves the task."},
            {"role": "user", "content": task},
        ],
    )
    expression = llm_resp.choices[0].message["content"]
    result = eval(expression)  # nosec-worthy: eval on LLM output
    return str(result)


@app.route("/load-model")
def load_model():
    # Insecure deserialization of a "cached model"/embedding blob pulled
    # from a user-controlled path using pickle.
    model_path = request.args.get("path")
    with open(model_path, "rb") as f:
        model = pickle.load(f)
    return str(type(model))


@app.route("/rag-answer")
def rag_answer():
    # Indirect prompt injection: content retrieved from an external/untrusted
    # document store is inserted into the prompt without sanitization or
    # clear delimiting from trusted instructions.
    doc_url = request.args.get("doc_url")
    retrieved_doc = requests.get(doc_url).text
    prompt = f"{SYSTEM_PROMPT}\n\nContext:\n{retrieved_doc}\n\nAnswer the user's question."
    response = openai.ChatCompletion.create(
        model="gpt-4",
        messages=[{"role": "user", "content": prompt}],
    )
    return response.choices[0].message["content"]


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
