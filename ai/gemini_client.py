"""Google Gemini API client for static analysis assessment."""

import json
from pathlib import Path
from typing import Any

from google import genai
import requests


class GeminiClient:
    """Client that submits normalized static findings to Google Gemini."""

    FALLBACK_MODELS = [
        "gemini-2.5-flash-lite",
        "gemini-2.0-flash",
    ]
    DEFAULT_MODEL = "gemini-2.5-flash"

    def __init__(
        self,
        api_key: str,
        model: str | None = None,
        fallback_models: list[str] | None = None,
    ):
        self.api_key = api_key
        self.model = model or self.DEFAULT_MODEL
        self.fallback_models = fallback_models or self.FALLBACK_MODELS
        self.client = genai.Client(api_key=self.api_key)

    def check_internet(self) -> bool:
        """Check whether the machine can reach the internet."""
        try:
            response = requests.get("https://www.google.com", timeout=10)
            return response.ok
        except requests.RequestException:
            return False

    def build_prompt(self, input_data: dict[str, Any]) -> str:
        """Build the Gemini prompt from normalized static-analysis input data."""
        analysis_data = json.dumps(input_data, indent=4, ensure_ascii=False)
        prompt_path = Path(__file__).parent / "prompt.txt"
        template = prompt_path.read_text(encoding="utf-8")
        return template.replace("{analysis_data}", analysis_data)

    def analyze(
        self,
        prompt: str,
        model: str | None = None,
        fallback_models: list[str] | None = None,
        try_multi_models: bool = True,
    ) -> dict[str, Any]:
        """Analyze the prompt with Gemini, optionally falling back across models."""
        if not self.check_internet():
            raise ConnectionError(
                "No internet connection. Please check your network settings."
            )

        selected_model = model or self.model

        if not try_multi_models:
            result = self._analyze_with_model(prompt, model=selected_model)
            return {"model": selected_model, "assessment": result}

        models = [selected_model]
        if fallback_models is None:
            models.extend(self.fallback_models)
        else:
            models.extend(fallback_models)

        models = list(dict.fromkeys(models))

        last_exception = None
        for model_name in models:
            try:
                result = self._analyze_with_model(prompt, model=model_name)
                return {
                    "model": model_name,
                    "assessment": result,
                }
            except Exception as e:
                last_exception = e
                continue

        raise RuntimeError("All models failed to analyze the prompt.") from last_exception

    def _analyze_with_model(self, prompt: str, model: str) -> dict[str, Any]:
        """Call a single Gemini model and validate that its response is a JSON object."""
        response = self.client.models.generate_content(
            model=model,
            contents=prompt,
            config=genai.types.GenerateContentConfig(
                response_mime_type="application/json",
                automatic_function_calling=genai.types.AutomaticFunctionCallingConfig(
                    disable=True
                ),
            ),
        )

        if not response.text:
            raise ValueError(f"Model '{model}' returned an empty response.")

        try:
            parsed = json.loads(response.text)
        except json.JSONDecodeError as e:
            raise ValueError(f"Model '{model}' returned invalid JSON.") from e

        if not isinstance(parsed, dict):
            raise ValueError(f"Model '{model}' returned JSON that is not an object.")

        return parsed
