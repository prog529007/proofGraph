"""Known-positive finite sanity calibration for the spider incubator.

This module records one explicit labeling of ``S(2,2,2,2,2,2)``.  It is a
representation/checker calibration only: it neither activates nor reports
progress on the universal six-arm graceful-spider conjecture.
"""

from __future__ import annotations

from .graceful import make_graceful_labeling_certificate, verify_graceful_labeling
from .independent import verify_graceful_labeling_independent
from .models import GracefulLabelingCertificate, SixArmSpiderInstance


SIX_ARM_LENGTH_TWO_LABELS = (0, 12, 1, 10, 2, 9, 7, 4, 11, 6, 5, 3, 8)


def six_arm_length_two_instance() -> SixArmSpiderInstance:
    return SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 2))


def six_arm_length_two_certificate() -> GracefulLabelingCertificate:
    instance = six_arm_length_two_instance()
    return make_graceful_labeling_certificate(
        instance,
        SIX_ARM_LENGTH_TWO_LABELS,
    )


def verify_six_arm_length_two_calibration() -> bool:
    instance = six_arm_length_two_instance()
    certificate = six_arm_length_two_certificate()
    return verify_graceful_labeling(
        instance, certificate
    ) and verify_graceful_labeling_independent(instance, certificate)


__all__ = [
    "SIX_ARM_LENGTH_TWO_LABELS",
    "six_arm_length_two_certificate",
    "six_arm_length_two_instance",
    "verify_six_arm_length_two_calibration",
]
