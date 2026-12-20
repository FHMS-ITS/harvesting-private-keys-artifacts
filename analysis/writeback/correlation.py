from dataclasses import dataclass

from analysis.correlations.matcher import longest_match, prepare_nonce, tail_match
from analysis.correlations.targets import Target


@dataclass(frozen=True)
class Lead:
    r: bytes
    msg_hash: bytes
    flipped: bool
    target: str
    target_input: str | None
    nonce_offset_bits: int
    target_offset_bits: int
    length_bits: int
    target_value: bytes
    target_width_bits: int


def signature_leads(
    *,
    r: bytes,
    msg_hash: bytes,
    nonce_by_orientation: dict[bool, tuple[bytes, int]],
    targets: list[Target],
    floor_bits: int,
) -> list[Lead]:
    leads: list[Lead] = []
    for flipped, (nonce_value, nonce_width) in nonce_by_orientation.items():
        probe = prepare_nonce(nonce_value, nonce_width, floor_bits)
        for target in targets:
            if target.tail_value is not None:
                match = tail_match(
                    nonce_value, nonce_width, target.tail_value, target.tail_width_bits
                )
            else:
                match = longest_match(probe, target.value, target.width_bits)
            if match is None:
                continue
            leads.append(
                Lead(
                    r=r,
                    msg_hash=msg_hash,
                    flipped=flipped,
                    target=target.name,
                    target_input=target.input_name,
                    nonce_offset_bits=match.nonce_offset_bits,
                    target_offset_bits=match.target_offset_bits,
                    length_bits=match.length_bits,
                    target_value=target.value,
                    target_width_bits=target.width_bits,
                )
            )
    return leads
