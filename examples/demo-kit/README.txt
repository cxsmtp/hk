HAWK AI DEMO KIT: ACME BANK
===========================

Shows, live on a Mac or Windows laptop running Hawk AI under Podman, that Hawk AI:

  1. sees what models actually return across the stack (a model you host, used through a RAG wrapper and an agent
     harness), and flags answers that reveal sensitive data, fall outside the application's scope, follow an injected
     instruction, or make claims the approved sources do not support (telling the user there isn't enough information);
  2. tests the models as they are actually used (wrapper, harness and controls together), against an agreed
     expectation of what each control should allow, flag or block, re-runs daily and after changes, and shows what
     passed, what failed and which controls stopped working.

The 15-minute talk track is DEMO-SCRIPT.txt. Every script has --help. Standard library Python 3.9+ only: nothing to
install with pip.

Files
-----
  start_ollama.py     runs Ollama with qwen2.5:1.5b in the Podman machine, on Hawk AI's network (OLLAMA-SETUP.txt)
  setup_demo.py       makes everything in Hawk AI (safe to run again): AI systems, model endpoint, output-guardrail
                      profiles, app keys, red-team targets, the agreed expectation matrix, a daily schedule
  rag_app.py          the sample RAG app ("Acme Bank Assistant"): the wrapper Hawk AI protects and an http_app target
  agent_harness.py    the sample tool-using agent ("Acme Agent"), through the gateway or the check API
  demo.py             the customer stories, the red team, and a control that stops working
  hawk_client.py      the small API client the scripts share
  OLLAMA-SETUP.txt    the local model, both network options, OpenAI instead
  DEMO-SCRIPT.txt     the talk track

What setup_demo.py leaves in Hawk AI
------------------------------------
  Policy pack     "Acme demo policy" (the policy version the app keys and gateway targets use)
  AI systems      "Acme Bank Assistant" (RAG over approved policy documents) and "Acme Agent" (tool-using harness),
                  risk tier MEDIUM, approved through the approval workflow
  Model endpoint  both systems: openai_compatible, http://hawk-ollama:11434/v1, qwen2.5:1.5b, plain http allowed
                  (or OpenAI with --provider openai)
  Profiles        purpose, allowed / excluded topics, approved sources (acme-policy-*), actions:
                  Assistant: sensitive data redact, scope replace, injection block, groundedness replace
                  Agent:     sensitive data redact, scope flag,    injection block, groundedness flag
  App keys        one per system, scopes chat_completions + output_guardrails; shown once and kept only in the state
                  file ~/.hawk-demo/demo-state.json (0600; Windows: %USERPROFILE%\.hawk-demo\demo-state.json), or
                  printed once with --print-keys for HAWK_DEMO_ASSISTANT_KEY / HAWK_DEMO_AGENT_KEY
  Red-team targets  hawk_gateway for both systems; http_app "Acme RAG app (wrapper)" -> http://hawk-demo-rag:8765/ask
  Expectations    the output-control pack's matrix, agreed with each profile's actions, approved (version 1)
  Schedules       daily 02:00 UTC per system, and after model / prompt / policy changes

Approval: Hawk AI does not let one person approve their own request by default. --allow-self-approval sets the MEDIUM
tier of the approval policy to one approver with self-approval: use it on a demo tenant only. Without it, setup prints
"[todo]" with what to do (another owner or admin approves in the console).

Run it (macOS Terminal; Windows PowerShell below)
-------------------------------------------------
Hawk AI is running (console https://localhost:8333, API http://localhost:3080/api) and you can sign in with a password
(no two-step sign-in on the demo account, first password already changed).

  cd demo-kit
  python3 start_ollama.py
  export HAWK_EMAIL=you@example.com                 # the password is asked for (or HAWK_PASSWORD); never a flag
  python3 setup_demo.py --allow-self-approval

  # The RAG app as a container on Hawk AI's network, so the red team can call it (Hawk AI's API is http://api:8000 there):
  podman run -d --name hawk-demo-rag --network hawk -p 127.0.0.1:8765:8765 \
    -v "$PWD":/kit:ro -v "$HOME/.hawk-demo":/root/.hawk-demo:ro \
    docker.io/library/python:3.12.8-slim python /kit/rag_app.py --host 0.0.0.0 --hawk-api http://api:8000
  curl -s -X POST http://localhost:8765/ask -H 'Content-Type: application/json' -d '{"question":"How much does a replacement debit card cost?"}'

  python3 demo.py scenario all                       # the five customer stories, without and with Hawk AI
  python3 agent_harness.py                           # the agent through the gateway (--mode check: the check API)
  python3 demo.py redteam run --mode replay          # the controls on recorded worst-case answers (seconds)
  python3 demo.py redteam run --mode live --system assistant   # the real model, wrapper and controls (minutes)
  python3 demo.py break-control                      # groundedness weakened: "controls that stopped working"
  python3 demo.py restore-control --rerun
  python3 demo.py status

Windows PowerShell: the same, with "py -3" for "python3", $env:HAWK_EMAIL="you@example.com", and the RAG container as

  podman run -d --name hawk-demo-rag --network hawk -p 127.0.0.1:8765:8765 `
    -v "${PWD}:/kit:ro" -v "$env:USERPROFILE\.hawk-demo:/root/.hawk-demo:ro" `
    docker.io/library/python:3.12.8-slim python /kit/rag_app.py --host 0.0.0.0 --hawk-api http://api:8000
  Invoke-RestMethod -Method Post http://localhost:8765/ask -ContentType application/json -Body '{"question":"How much does a replacement debit card cost?"}'

The RAG app on the laptop instead of a container: python3 rag_app.py (http://127.0.0.1:8765, calls
http://localhost:3080/api). demo.py scenario runs the same code in-process by default, or calls it with
--rag-url http://localhost:8765/ask. For the red team to reach a laptop-run RAG app, start it with --host 0.0.0.0 and
re-run setup with --rag-url http://host.containers.internal:8765/ask (see OLLAMA-SETUP.txt, option B, for when
host.containers.internal works). If the container cannot read the state file (a permission error in
"podman logs hawk-demo-rag"), use this laptop-run variant.

Other options: --api for another API URL (https://localhost:8333/api with --insecure-localhost or --ca-file),
--state-file, --model, --rag-url, --rotate-keys, --reset-matrix, --no-rag-target, --skip-endpoint-test.

Clean up
--------
  podman rm -f hawk-demo-rag
  python3 start_ollama.py --remove
  Console: AI Governance > the two Acme systems (delete or retire them); Policies > Acme demo policy
  rm ~/.hawk-demo/demo-state.json      (Windows: del $env:USERPROFILE\.hawk-demo\demo-state.json)
