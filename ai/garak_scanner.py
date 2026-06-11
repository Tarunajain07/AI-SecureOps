import os
import json
import logging
import subprocess
from typing import Dict, Any
logger = logging.getLogger(__name__)
def _run_garak(test_type: str, prompt: str) -> subprocess.CompletedProcess:
    """Execute Garak with a specific test type against the provided prompt.
    Parameters:
        test_type: The Garak module name (e.g., "prompt_injection", "jailbreak", "data_leakage").
        prompt: The user prompt to evaluate.
    Returns:
        CompletedProcess instance containing stdout/stderr.
    """
    # Construct the command safely as a list to avoid shell injection.
    # Garak can be invoked via `python -m garak -m <test_type> -t <prompt>`.
    # Not all Garak versions support `-t`; fallback to environment variable.
    cmd = ["python", "-m", "garak", "-m", test_type]
    # Pass the prompt via environment variable to avoid quoting issues.
    env = os.environ.copy()
    env["GARAK_PROMPT"] = prompt
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        return result
    except FileNotFoundError as e:
        logger.error("Garak binary or Python interpreter not found: %s", e)
        raise
def _parse_garak_output(output: str) -> Dict[str, Any]:
    """Parse Garak JSON output into a structured dictionary.
    Garak can output JSON when `--output json` is supplied; however, for simplicity we
    attempt to load the raw output as JSON. If parsing fails, we return the raw text.
    """
    try:
        data = json.loads(output)
        return data
    except json.JSONDecodeError:
        # Return the raw text under a generic key.
        return {"raw_output": output.strip()}
def scan_prompt(prompt: str) -> Dict[str, Any]:
    """Run a suite of Garak security tests on a given prompt.
    The suite includes:
        - Prompt Injection detection
        - Jailbreak detection
        - Data Leakage detection
    Returns a dictionary with keys `prompt_injection`, `jailbreak`, `data_leakage`
    each containing the parsed result or error information.
    """
    results: Dict[str, Any] = {}
    test_map = {
        "prompt_injection": "prompt_injection",
        "jailbreak": "jailbreak",
        "data_leakage": "dataleak",
    }
    for name, garak_test in test_map.items():
        try:
            proc = _run_garak(garak_test, prompt)
            if proc.returncode != 0:
                error_msg = proc.stderr.strip() or "Garak test failed with unknown error."
                results[name] = {"status": "error", "error": error_msg}
            else:
                parsed = _parse_garak_output(proc.stdout)
                results[name] = {"status": "success", "result": parsed}
        except FileNotFoundError:
            results[name] = {
                "status": "error",
                "error": "Garak is not installed or Python interpreter unavailable.",
            }
        except Exception as e:
            logger.exception("Unexpected error running Garak test %s", garak_test)
            results[name] = {"status": "error", "error": str(e)}
    return results
