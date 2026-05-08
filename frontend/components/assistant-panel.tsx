"use client";

import { FormEvent, useState } from "react";

import { PanelShell } from "@/components/panel-shell";
import { LogRecord } from "@/lib/types";

type ChatMessage = {
  role: "user" | "assistant";
  content: string;
};

type AssistantPanelProps = {
  selectedTestName: string;
  techniqueId: string;
  kqlQuery: string;
  logs: LogRecord[];
};

const starterPrompts = [
  "Generate detection",
  "Explain logs",
  "What stands out in these logs?",
  "How should I improve this query?"
];

function renderMessageContent(content: string) {
  const segments = content.split(/```(\w+)?\n?([\s\S]*?)```/g);
  const nodes: JSX.Element[] = [];

  for (let index = 0; index < segments.length; index += 3) {
    const textBlock = segments[index];
    if (textBlock?.trim()) {
      const lines = textBlock.trim().split("\n");
      nodes.push(
        <div key={`text-${index}`} className="space-y-2">
          {lines.map((line, lineIndex) => {
            const trimmed = line.trim();

            if (!trimmed) {
              return <div key={`space-${lineIndex}`} className="h-2" />;
            }

            if (trimmed.startsWith("### ")) {
              return (
                <h4 key={`h3-${lineIndex}`} className="text-sm font-semibold text-slate-900">
                  {trimmed.replace(/^###\s+/, "")}
                </h4>
              );
            }

            if (trimmed.startsWith("## ")) {
              return (
                <h3 key={`h2-${lineIndex}`} className="text-base font-semibold text-slate-900">
                  {trimmed.replace(/^##\s+/, "")}
                </h3>
              );
            }

            if (trimmed.startsWith("# ")) {
              return (
                <h2 key={`h1-${lineIndex}`} className="text-lg font-semibold text-slate-900">
                  {trimmed.replace(/^#\s+/, "")}
                </h2>
              );
            }

            if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
              return (
                <div key={`bullet-${lineIndex}`} className="flex gap-2 text-sm leading-6 text-slate-700">
                  <span className="mt-2 h-1.5 w-1.5 rounded-full bg-sky-500" />
                  <span>{trimmed.slice(2)}</span>
                </div>
              );
            }

            return (
              <p key={`p-${lineIndex}`} className="whitespace-pre-wrap text-sm leading-6 text-slate-700">
                {line}
              </p>
            );
          })}
        </div>
      );
    }

    const language = segments[index + 1];
    const code = segments[index + 2];

    if (!code?.trim()) {
      continue;
    }

    nodes.push(
      <div key={`code-${index}`} className="overflow-hidden rounded-2xl border border-slate-200 bg-slate-950">
        <div className="border-b border-white/10 px-3 py-2 text-[10px] uppercase tracking-[0.24em] text-slate-400">
          {language || "code"}
        </div>
        <pre className="overflow-x-auto p-4 text-xs leading-6 text-cyan-100">
          <code>{code.trim()}</code>
        </pre>
      </div>
    );
  }

  return nodes;
}

export function AssistantPanel({
  selectedTestName,
  techniqueId,
  kqlQuery,
  logs
}: AssistantPanelProps) {
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      role: "assistant",
      content: `Ready to help with ${selectedTestName}. Ask about detections, query tuning, log interpretation, or attack analysis.`
    }
  ]);
  const [isLoading, setIsLoading] = useState(false);

  async function submitPrompt(prompt: string) {
    const trimmed = prompt.trim();
    if (!trimmed || isLoading) {
      return;
    }

    setMessages((current) => [...current, { role: "user", content: trimmed }]);
    setInput("");
    setIsLoading(true);

    try {
      const response = await fetch("/api/assistant", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          prompt: trimmed,
          selectedTestName,
          techniqueId,
          kqlQuery,
          logs: logs.map((log) => ({
            timestamp: log.timestamp,
            source:
              log.message.application.name ??
              log.message.service.name ??
              log.message.process.name ??
              "normalized-log",
            eventId: log.message.activity_id != null ? String(log.message.activity_id) : "-",
            severity: log.message.severity ?? "unknown",
            message: log.message
          }))
        })
      });

      const data = (await response.json()) as { error?: string; message?: string };
      setMessages((current) => [
        ...current,
        {
          role: "assistant",
          content: data.message ?? data.error ?? "No response returned."
        }
      ]);
    } catch {
      setMessages((current) => [
        ...current,
        {
          role: "assistant",
          content:
            "The assistant request failed. If you want live ChatGPT responses here, set OPENAI_API_KEY and try again."
        }
      ]);
    } finally {
      setIsLoading(false);
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void submitPrompt(input);
  }

  return (
    <PanelShell title="AI Assistant" eyebrow="Analyst Copilot">
      <div className="flex h-full min-h-0 flex-col p-4">
        <div className="mb-3 rounded-2xl border border-sky-200 bg-sky-50 px-3 py-2 text-xs uppercase tracking-[0.22em] text-sky-700">
          Focused on {selectedTestName} | {techniqueId}
        </div>

        <div className="mb-4 flex flex-wrap gap-2">
          {starterPrompts.map((prompt) => (
            <button
              key={prompt}
              type="button"
              onClick={() => void submitPrompt(prompt)}
              className="rounded-full border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition hover:border-sky-300 hover:bg-sky-50"
            >
              {prompt}
            </button>
          ))}
        </div>

        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto pr-1">
          {messages.map((message, index) => (
            <div
              key={`${message.role}-${index}`}
              className={`rounded-2xl px-4 py-3 text-sm leading-6 ${
                message.role === "assistant"
                  ? "border border-slate-200 bg-slate-50 text-slate-800"
                  : "ml-8 border border-sky-200 bg-sky-50 text-slate-900"
              }`}
            >
              <div className="mb-1 text-[10px] uppercase tracking-[0.26em] text-slate-500">
                {message.role}
              </div>
              <div className="space-y-3">{renderMessageContent(message.content)}</div>
            </div>
          ))}

          {isLoading ? (
            <div className="rounded-2xl border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-500">
              Thinking...
            </div>
          ) : null}
        </div>

        <form onSubmit={handleSubmit} className="mt-4">
          <div className="rounded-2xl border border-slate-200 bg-white p-2">
            <input
              value={input}
              onChange={(event) => setInput(event.target.value)}
              placeholder="Ask about detections, logs, or query improvements"
              className="w-full border-0 bg-transparent px-2 py-2 text-sm text-slate-900 outline-none placeholder:text-slate-400"
            />
          </div>
        </form>
      </div>
    </PanelShell>
  );
}
