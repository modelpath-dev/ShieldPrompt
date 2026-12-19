"""A synthetic masking round trip. No model call, network request, or saved vault."""

from shieldprompt import Shield
from shieldprompt.entities import EntityType
from shieldprompt.vault import Vault


def main():
    shield = Shield(entities={EntityType.EMAIL_ADDRESS}, vault=Vault())
    text = "Send the receipt to alice@example.com."
    masked = shield.mask(text)
    # Stand in for a model reply; this demo never sends anything to a model.
    reply = masked.replace("Send", "I'll send", 1)
    restored = shield.unmask(reply)
    assert "alice@example.com" not in masked
    assert restored == "I'll send the receipt to alice@example.com."

    print("Synthetic example. No model call or network request.\n")
    print(f"Original:       {text}")
    print(f"Masked prompt:  {masked}")
    print(f"Example reply:  {reply}")
    print(f"Restored:       {restored}")
    print("\nThis demo detects emails only. Review masked output before sending real data.")


if __name__ == "__main__":
    main()
