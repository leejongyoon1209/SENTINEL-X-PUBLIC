"""Restricted episode attribution; never imported by model-facing readers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import uuid5

from .canonical import canonical_text, format_utc, parse_utc
from .constants import OPPORTUNITY_NAMESPACE, PRIMARY_ATTACK_CONDITIONS, EpisodeKind
from .time_contract import half_open_overlap_seconds


@dataclass(frozen=True)
class Episode:
    condition_id: str | None
    kind: EpisodeKind
    affected_scope_type: str
    affected_scope_key: str
    episode_start: datetime
    episode_end: datetime
    scenario_run_id: str
    execution_mode: str

    def __post_init__(self) -> None:
        if parse_utc(self.episode_start) >= parse_utc(self.episode_end):
            raise ValueError("episode_start must be before episode_end")
        if self.kind is EpisodeKind.HARD_NEGATIVE and self.condition_id is not None:
            raise ValueError("hard-negative condition/attack-family truth must be null")
        if self.kind is EpisodeKind.ATTACK and self.condition_id not in PRIMARY_ATTACK_CONDITIONS:
            raise ValueError("attack episode must use one frozen primary condition")

    @property
    def episode_id(self) -> str:
        material = {
            "affected_scope_key": self.affected_scope_key,
            "affected_scope_type": self.affected_scope_type,
            "condition_id": self.condition_id,
            "episode_contract_version": "episode-v2.0.0",
            "episode_end": format_utc(self.episode_end),
            "episode_start": format_utc(self.episode_start),
            "scenario_run_id": self.scenario_run_id,
        }
        return str(uuid5(OPPORTUNITY_NAMESPACE, canonical_text(material)))


def exposure_evidence(
    *,
    context_start: datetime,
    context_end: datetime,
    target_start: datetime,
    target_end: datetime,
    opportunity_scope_type: str,
    opportunity_scope_key: str,
    episode: Episode,
) -> dict[str, Any]:
    context_duration = (parse_utc(context_end) - parse_utc(context_start)).total_seconds()
    if context_duration != 3600 or parse_utc(context_end) != parse_utc(target_start):
        raise ValueError("attribution requires the frozen 3600-second causal context boundary")
    target_duration = (parse_utc(target_end) - parse_utc(target_start)).total_seconds()
    if target_duration != 60:
        raise ValueError("attribution target must be exactly 60 seconds")
    target_overlap = half_open_overlap_seconds(
        target_start, target_end, episode.episode_start, episode.episode_end
    )
    context_overlap = half_open_overlap_seconds(
        context_start, context_end, episode.episode_start, episode.episode_end
    )
    scope_match = (
        opportunity_scope_type == episode.affected_scope_type
        and opportunity_scope_key == episode.affected_scope_key
    )
    overlap_start = max(parse_utc(target_start), parse_utc(episode.episode_start))
    overlap_end = min(parse_utc(target_end), parse_utc(episode.episode_end))
    return {
        "scope_match": scope_match,
        "is_positive": scope_match and target_overlap > 0,
        "overlap_start": format_utc(overlap_start) if target_overlap > 0 else None,
        "overlap_end": format_utc(overlap_end) if target_overlap > 0 else None,
        "overlap_duration_seconds": target_overlap,
        "overlap_fraction": target_overlap / 60.0,
        "episode_start_offset_seconds": (
            parse_utc(episode.episode_start) - parse_utc(target_start)
        ).total_seconds(),
        "episode_end_offset_seconds": (
            parse_utc(episode.episode_end) - parse_utc(target_start)
        ).total_seconds(),
        "context_overlap_duration_seconds": context_overlap,
    }


def validate_episode_collisions(episodes: list[Episode]) -> None:
    for index, left in enumerate(episodes):
        for right in episodes[index + 1 :]:
            same_scope = (
                left.affected_scope_type == right.affected_scope_type
                and left.affected_scope_key == right.affected_scope_key
            )
            if not same_scope:
                continue
            overlap = half_open_overlap_seconds(
                left.episode_start, left.episode_end, right.episode_start, right.episode_end
            )
            if overlap <= 0:
                continue
            if left.kind is EpisodeKind.ATTACK and right.kind is EpisodeKind.ATTACK:
                raise ValueError("overlapping primary-family episodes on one scope")
            elif left.kind is not right.kind:
                raise ValueError("attack/hard-negative overlap on one scope")


def validate_hard_negative_label(label: dict[str, Any]) -> None:
    if label.get("truth_class") != "BENIGN":
        raise ValueError("hard negative must be BENIGN")
    if label.get("evaluation_cohort") != "TEST_HARD_NEGATIVE":
        raise ValueError("hard negative must be TEST_HARD_NEGATIVE")
    if label.get("condition_id") is not None:
        raise ValueError("hard negative condition truth must be null")
