from enum import StrEnum


class FreezeState(StrEnum):
    GENERATING = "GENERATING"
    VALIDATING = "VALIDATING"
    FROZEN = "FROZEN"
    FAILED = "FAILED"


def transition(current: FreezeState, target: FreezeState) -> FreezeState:
    allowed = {
        FreezeState.GENERATING: {FreezeState.VALIDATING, FreezeState.FAILED},
        FreezeState.VALIDATING: {FreezeState.FROZEN, FreezeState.FAILED},
        FreezeState.FROZEN: set(),
        FreezeState.FAILED: set(),
    }
    if target not in allowed[current]:
        raise ValueError(f"invalid Dataset v1 lifecycle transition: {current} -> {target}")
    return target
