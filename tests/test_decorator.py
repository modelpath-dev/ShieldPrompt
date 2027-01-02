"""Tests for the @mask_pii decorator."""

import asyncio
import inspect

import pytest

from shieldprompt import mask_pii


def test_sync_decorator():
    @mask_pii(entities=["EMAIL_ADDRESS"], use_ner=False)
    def echo(prompt: str) -> str:
        # The prompt should be masked
        assert "alice@test.com" not in prompt
        assert "[EMAIL_ADDRESS_1]" in prompt
        return f"Got: {prompt}"

    result = echo("Send to alice@test.com")
    # The result should be unmasked
    assert "alice@test.com" in result
    assert "[EMAIL_ADDRESS_1]" not in result


def test_async_decorator():
    @mask_pii(entities=["EMAIL_ADDRESS"], use_ner=False)
    async def echo_async(prompt: str) -> str:
        assert "bob@test.com" not in prompt
        return f"Got: {prompt}"

    result = asyncio.run(echo_async("Send to bob@test.com"))
    assert "bob@test.com" in result


@pytest.mark.filterwarnings("error::DeprecationWarning")
def test_sync_wrapper_selection_without_deprecation_warning():
    @mask_pii(entities=["EMAIL_ADDRESS"], use_ner=False, unmask_response=False)
    def echo(prompt):
        assert prompt == "[EMAIL_ADDRESS_1]"
        return prompt

    assert not inspect.iscoroutinefunction(echo)
    assert echo("demo@example.test") == "[EMAIL_ADDRESS_1]"


@pytest.mark.filterwarnings("error::DeprecationWarning")
def test_async_wrapper_selection_without_deprecation_warning():
    @mask_pii(entities=["EMAIL_ADDRESS"], use_ner=False)
    async def reply(prompt):
        assert prompt == "[EMAIL_ADDRESS_1]"
        return prompt

    assert inspect.iscoroutinefunction(reply)
    assert asyncio.run(reply("demo@example.test")) == "demo@example.test"


def test_decorator_with_kwargs():
    @mask_pii(
        entities=["EMAIL_ADDRESS", "PHONE_NUMBER"],
        use_ner=False,
        mask_kwargs=["context"],
    )
    def process(prompt: str, context: str = "") -> str:
        assert "alice@test.com" not in prompt
        assert "(555) 123-4567" not in context
        return f"{prompt} | {context}"

    result = process(
        "Email alice@test.com", context="Call (555) 123-4567"
    )
    assert "alice@test.com" in result
    assert "(555) 123-4567" in result


def test_decorator_no_pii():
    @mask_pii(entities=["EMAIL_ADDRESS"], use_ner=False)
    def echo(prompt: str) -> str:
        return prompt

    result = echo("Hello world")
    assert result == "Hello world"


def test_decorator_dict_response():
    @mask_pii(entities=["EMAIL_ADDRESS"], use_ner=False)
    def respond(prompt: str) -> dict:
        return {"message": prompt, "status": "ok"}

    result = respond("Contact alice@test.com")
    assert "alice@test.com" in result["message"]
    assert result["status"] == "ok"


def test_positional_arg_fallback():
    @mask_pii(entities=["EMAIL_ADDRESS"], use_ner=False, param_name="nonexistent")
    def echo(text: str) -> str:
        assert "alice@test.com" not in text
        return text

    result = echo("Email alice@test.com")
    assert "alice@test.com" in result


def test_decorator_selects_named_keyword_only_message_after_positional_model():
    @mask_pii(entities=["EMAIL_ADDRESS"], use_ner=False, param_name="message")
    def echo(model, *, message):
        assert model == "demo-model"
        assert message == "To [EMAIL_ADDRESS_1]"
        return message
        
    assert echo("demo-model", message="To alice@example.test") == (
        "To alice@example.test"
    )
    
    
def test_sync_decorator_restores_caller_vault_when_function_raises():
    from shieldprompt.vault import Vault, get_vault, reset_vault, set_vault

    outer = Vault()
    assert outer.store("EMAIL_ADDRESS", "outer@example.test") == "[EMAIL_ADDRESS_1]"
    token = set_vault(outer)
    try:
        @mask_pii(entities=["EMAIL_ADDRESS"], use_ner=False)
        def fail(prompt: str) -> None:
            assert prompt == "[EMAIL_ADDRESS_1]"
            assert get_vault() is not outer
            assert get_vault().restore("[EMAIL_ADDRESS_1]") == "inner@example.test"
            raise RuntimeError("synthetic failure")

        with pytest.raises(RuntimeError, match="synthetic failure"):
            fail("inner@example.test")

        assert get_vault() is outer
        assert outer.mappings == {"[EMAIL_ADDRESS_1]": "outer@example.test"}
    finally:
        reset_vault(token)
