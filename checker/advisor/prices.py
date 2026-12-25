"""What the advisor's requests cost, to show before sending (Phase 3 plan,
PR 3.2). US dollars per million tokens, from Anthropic's published prices
as of the date below; a model not listed has no estimate, and the run asks
before sending."""

from dataclasses import dataclass
from typing import Any

PRICES_AS_OF = "2026-12-25"


@dataclass(frozen=True)
class Price:
    input: float
    output: float
    cache_read: float
    # What a request with a prompt over LONG_PROMPT tokens costs instead, if that differs.
    long: "Price | None" = None

    def at(self, prompt_tokens: int) -> "Price":
        return self.long if self.long and prompt_tokens > LONG_PROMPT else self

    @property
    def cache_write(self) -> float:  # five-minute cache writes cost 1.25 times input
        return self.input * 1.25


LONG_PROMPT = 100_000  # tokens, cache reads and writes included

# All as published (platform.claude.com/docs/en/about-claude/pricing).
PRICES = {
    "claude-fable-5-2": Price(8.00, 40.00, 0.20),
    "claude-fable-5-1": Price(10.00, 50.00, 0.25),
    "claude-opus-5-6": Price(4.00, 20.00, 0.20),
    "claude-opus-5-5": Price(4.00, 20.00, 0.20),
    "claude-opus-5": Price(5.00, 25.00, 0.50),
    "claude-opus-4-8": Price(5.00, 25.00, 0.50),
    "claude-sonnet-5-6": Price(2.00, 10.00, 0.10),
    "claude-sonnet-5-5": Price(2.00, 10.00, 0.10),
    "claude-sonnet-5": Price(2.00, 10.00, 0.20),
    "claude-haiku-5-5": Price(0.10, 0.50, 0.01, long=Price(0.50, 2.50, 0.05)),
}


# The models Anthropic's server-side fallback may re-run a declined request
# on (decision 3): an estimate with the fallback on allows for the dearest.
FALLBACK_MODELS = ("claude-opus-5", "claude-opus-4-8")


def server_fallback(model: str) -> bool:
    """Whether a model takes Anthropic's server-side fallback: the Haiku
    models have none, and a request asking for one is refused."""
    return not model.startswith("claude-haiku-")


# A real case file of 86 000 characters was 35 800 tokens (2026-10-29):
# about 2.4 characters a token, so 2 errs high, as an estimate should.
CHARACTERS_PER_TOKEN = 2


def tokens_in(text: str) -> int:
    """About how many tokens a request is, counted here: nothing is sent to
    estimate it."""
    return len(text) // CHARACTERS_PER_TOKEN + 1


# A typical answer: the first real request's was 2 618 tokens (2026-10-29).
TYPICAL_OUTPUT = 4_000


@dataclass(frozen=True)
class Estimate:
    likely: float  # the input and a typical answer, no fallback
    most: float  # the longest answer, and a re-run on a fallback model if on


def estimate(
    model: str, input_tokens: int, max_output_tokens: int, fallback: bool = False
) -> Estimate | None:
    """What a request will likely cost and the most it can, or None for a
    model without a price. The input is priced as a cache write (a first
    request writes the cache). The limit is checked against the likely
    cost; the most is shown beside it."""
    price = PRICES.get(model)
    if price is None:
        return None
    price = price.at(input_tokens)
    first_input = input_tokens * price.cache_write / 1e6
    likely = first_input + TYPICAL_OUTPUT * price.output / 1e6
    most = first_input + max_output_tokens * price.output / 1e6
    if fallback:
        dearest = max((PRICES[m] for m in FALLBACK_MODELS), key=lambda p: p.input + p.output)
        most += input_tokens * dearest.cache_write / 1e6 + max_output_tokens * dearest.output / 1e6
    return Estimate(likely, most)


def _priced(price: Price, usage: dict[str, Any]) -> float:
    kinds = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
    price = price.at(sum(usage.get(kind) or 0 for kind in kinds))
    return (
        (usage.get("input_tokens") or 0) * price.input
        + (usage.get("cache_creation_input_tokens") or 0) * price.cache_write
        + (usage.get("cache_read_input_tokens") or 0) * price.cache_read
        + (usage.get("output_tokens") or 0) * price.output
    ) / 1e6


def cost(model: str, usage: dict[str, Any], iterations: list[dict[str, Any]] = ()) -> float | None:
    """What a request cost: each model that ran priced at its own rate
    (the usage per model, which `send` fills in from the fallback chain),
    else the whole usage at `model`'s; None when a model that ran has no
    price."""
    if iterations:
        total = 0.0
        for hop in iterations:
            price = PRICES.get(hop.get("model") or model)
            if price is None:
                return None
            total += _priced(price, hop)
        return total
    price = PRICES.get(model)
    return _priced(price, usage) if price is not None else None
