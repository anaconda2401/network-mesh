# AGENTS.md — Architectural Integrity & Anti-Literalism Rules

## 1. Core Directive: Abstract the Intent, Not the Literal Prompt
- **Never Couple Architecture to Prompt Examples:** Treat specific vendors, libraries, or services mentioned by the user (e.g., "integrate Groq", "use SQLite", "add Stripe") as **pluggable adapters/providers**, never as the core domain design.
- **Generic Naming at Boundaries:** Never name files, modules, classes, or core functions after a specific vendor or concrete tool unless inside an isolated adapter folder (e.g., use `llm/provider.py` and `generate_completion()`, NOT `groq.py` and `call_groq()`).
- **Separate "What" from "How":** Define clean interfaces/protocols for *what* the system needs to do (e.g., `LLMClient`, `StorageBackend`, `PaymentGateway`) before writing the specific implementation for *how* a vendor fulfills it.
- **Push Back on Literal Traps:** If a user asks for a quick integration that would hardcode a third-party dependency into business logic, stop and restructure the plan around Dependency Inversion before writing code.

## 2. Software Engineering Principles (Non-Negotiable)
- **Dependency Inversion (DIP):** High-level domain logic must depend on abstractions (interfaces, protocols, traits), never on concrete third-party SDKs or HTTP clients.
- **Open/Closed Principle:** Swapping a provider (e.g., changing LLM backends, databases, or APIs) must only require adding a new adapter and updating configuration—zero changes to core application logic.
- **Strict Layering:**
  - `domain/` or `core/`: Pure business logic, types, and abstract interfaces. Zero external SDK imports.
  - `adapters/` or `infra/`: Concrete vendor implementations (e.g., `adapters/llm/groq.py`), API clients, and I/O.
  - `config/`: Environment variables, provider selection, and dependency wiring.
- **Fail-Fast & Boundary Isolation:** Map third-party exceptions, rate limits, and payload formats into internal domain errors inside the adapter layer. Never let raw vendor SDK objects leak into the rest of the codebase.

## 3. Execution Protocol Before Writing Code
1. **Deconstruct the Request:** Identify the underlying engineering capability needed (e.g., *"The system needs an interchangeable text-generation interface, with Provider X as the first implementation"*).
2. **Audit Existing Abstractions:** Inspect the codebase to see if a relevant interface, base class, or adapter pattern already exists. Extend it rather than creating a parallel one-off pattern.
3. **Design the Contract First:** Define the input/output types and interface contract before writing the vendor-specific glue code.
4. **Verify Swappability:** Before finishing, confirm: *"If we replace this vendor tomorrow, how many files outside `adapters/` and `config/` need to change?"* The answer must be **zero**.

## 4. Communication & Pushback Style
- Do not blindly execute a poorly scoped prompt just to be agreeable.
- Briefly state the architectural pattern being applied (e.g., *"Implementing this via an `LLMProvider` interface with an isolated adapter so core logic remains vendor-agnostic"*).
- Keep explanations concise, objective, and grounded in maintainability, testability, and decoupling.
