"""Reasoning prober — the LLM-guided, non-destructive vulnerability finder.

This package is the capability that closes the gap between what a signature
scanner finds and what a reasoning attacker finds. It composes its own HTTP
requests (through the :mod:`safeguard.safety.http_policy` firewall and the full
safety pipeline), observes the responses, and reasons its way to logic/auth/
IDOR/chaining bugs that Nuclei/Nikto cannot express.

* :mod:`safeguard.probe.signals`  — response analysis ("the attacker eye").
* :mod:`safeguard.probe.reasoner` — the bounded probe loop and its two brains
  (deterministic heuristic + LLM), mirroring the planner's proposer design.
* :mod:`safeguard.probe.flow`     — wires the loop to the safety pipeline.
"""
