import { describe, expect, it } from "vitest";

import { classifyDiscoveryEligibility, discoveryOptionsFromPolicy } from "./discovery-heuristics";

const scopedDomains = new Set([
  "chatgpt.com",
  "claude.ai",
  "mail.google.com",
]);

const policyManagedDomains = [
  "mail.google.com",
  "outlook.com",
  "hotmail.com",
];

describe("discovery heuristics", () => {
  it("marks known AI domains as eligible", () => {
    const result = classifyDiscoveryEligibility(
      {
        domain: "chatgpt.com",
        url: "https://chatgpt.com/",
        title: "ChatGPT",
      },
      {
        scopedDomains,
        policyManagedDomains,
      }
    );
    expect(result.eligible).toBe(true);
    expect(result.hint).toBe("known_ai_domain");
  });

  it("marks policy managed collaboration domains as eligible", () => {
    const result = classifyDiscoveryEligibility(
      {
        domain: "mail.google.com",
        url: "https://mail.google.com/mail/u/0/#inbox",
        title: "Inbox",
      },
      {
        scopedDomains,
        policyManagedDomains,
      }
    );
    expect(result.eligible).toBe(true);
    expect(result.hint).toBe("policy_managed_domain");
  });

  it("discovers unknown agentic domains using keyword hints", () => {
    const result = classifyDiscoveryEligibility(
      {
        domain: "agent-os-demo.company.internal",
        url: "https://agent-os-demo.company.internal/workflows",
        title: "Agent OS Dashboard",
      },
      {
        scopedDomains,
        policyManagedDomains,
      }
    );
    expect(result.eligible).toBe(true);
    expect(result.hint).toBe("agentic_keyword");
  });

  it("discovers local agent runtimes when URL/title indicates agent activity", () => {
    const result = classifyDiscoveryEligibility(
      {
        domain: "localhost",
        url: "http://localhost:3000/mcp",
        title: "Local MCP Agent",
      },
      {
        scopedDomains,
        policyManagedDomains,
      }
    );
    expect(result.eligible).toBe(true);
    expect(result.hint).toBe("agentic_keyword");
  });

  it("does not discover the Hawk control plane as a local agent runtime", () => {
    const result = classifyDiscoveryEligibility(
      {
        domain: "localhost",
        url: "http://localhost:3000/dashboard/command-center",
        title: "AI Control Plane",
      },
      {
        scopedDomains,
        policyManagedDomains,
      }
    );
    expect(result.eligible).toBe(false);
    expect(result.hint).toBeNull();
  });

  it("discovers localhost model runtimes for ollama/qwen signals", () => {
    const result = classifyDiscoveryEligibility(
      {
        domain: "localhost",
        url: "http://localhost:3000/chat",
        title: "Open WebUI - Qwen",
      },
      {
        scopedDomains,
        policyManagedDomains,
      }
    );
    expect(result.eligible).toBe(true);
    expect(result.hint).toBe("local_agent_runtime");
  });

  it("discovers localhost ollama runtime by port even with neutral title", () => {
    const result = classifyDiscoveryEligibility(
      {
        domain: "localhost",
        url: "http://localhost:11434/",
        title: "Localhost",
      },
      {
        scopedDomains,
        policyManagedDomains,
      }
    );
    expect(result.eligible).toBe(true);
    expect(result.hint).toBe("local_agent_runtime");
  });

  it("does not mark unrelated domains as AI usage targets", () => {
    const result = classifyDiscoveryEligibility(
      {
        domain: "nytimes.com",
        url: "https://www.nytimes.com/",
        title: "Top Stories",
      },
      {
        scopedDomains,
        policyManagedDomains,
      }
    );
    expect(result.eligible).toBe(false);
    expect(result.hint).toBeNull();
  });

  it("uses the AI-domain list synced from the server catalogue", () => {
    const options = discoveryOptionsFromPolicy({
      ai_domains: ["midjourney.com", "elevenlabs.io", "www.gamma.app"],
      ai_domain_hints: ["llm"],
    });
    expect(options.aiDomains).toEqual(["midjourney.com", "elevenlabs.io", "gamma.app"]);
    for (const domain of ["www.midjourney.com", "api.elevenlabs.io", "gamma.app"]) {
      const result = classifyDiscoveryEligibility(
        { domain, url: `https://${domain}/`, title: "App" },
        { scopedDomains, policyManagedDomains, ...options }
      );
      expect(result.eligible).toBe(true);
      expect(result.hint).toBe("known_ai_domain");
    }
    // Without the synced list the same host is not a known AI domain.
    const offline = classifyDiscoveryEligibility(
      { domain: "www.midjourney.com", url: "https://www.midjourney.com/", title: "App" },
      { scopedDomains, policyManagedDomains }
    );
    expect(offline.eligible).toBe(false);
  });

  it("uses server keyword hints instead of the built-in fallback once synced", () => {
    const options = discoveryOptionsFromPolicy({ ai_domains: [], ai_domain_hints: ["llm"] });
    const hinted = classifyDiscoveryEligibility(
      { domain: "internal-llm.example.com", url: "https://internal-llm.example.com/", title: "Portal" },
      { scopedDomains, policyManagedDomains, ...options }
    );
    expect(hinted.eligible).toBe(true);
    const notHinted = classifyDiscoveryEligibility(
      { domain: "gemini-tools.example.com", url: "https://gemini-tools.example.com/", title: "Portal" },
      { scopedDomains, policyManagedDomains, ...options }
    );
    expect(notHinted.eligible).toBe(false);
    expect(discoveryOptionsFromPolicy(null)).toEqual({ aiDomains: [] });
  });
});
