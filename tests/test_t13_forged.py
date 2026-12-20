"""T13 (Hide: forged knocks), without root: every knock the two T13 tools send
is fed to the real KnockChecker (tests/test_knock.py's lab: fake clock, fake
firewall), so the expected results the tools print are checked here.
"""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests.test_knock import ADMIN_IP, ADMIN_KEY, ATTACKER_IP, knock, lab  # noqa: F401  (lab is a fixture)
from tools.t13_admin import signed_forgeries
from tools.t13_forge import changed_copies, forged_payloads


def rejected_with(lab, payload, source, expected):  # noqa: F811
    assert not lab.handle(payload, source)
    assert lab.lines[-1].startswith(f"knock rejected from {source}: {expected}"), lab.lines[-1]


def test_kalis_forgeries_are_all_rejected(lab):  # noqa: F811
    for label, payload, expected in forged_payloads("mohammad", ATTACKER_IP, 1100.0,
                                                    Ed25519PrivateKey.generate()):
        rejected_with(lab, payload, ATTACKER_IP, expected)
    assert lab.opened == []


def test_changed_copies_of_a_real_knock_are_all_rejected(lab):  # noqa: F811
    for label, payload, expected in changed_copies(knock(1099.0), ATTACKER_IP, 1100.0):
        rejected_with(lab, payload, ATTACKER_IP, expected)
    assert lab.opened == []


def test_changed_copies_fail_on_the_signature_even_from_the_admins_address(lab):  # noqa: F811
    """With the source spoofed as the admin, the signature still catches every change."""
    for label, payload, expected in changed_copies(knock(1099.0), ATTACKER_IP, 1100.0):
        rejected_with(lab, payload, ADMIN_IP, expected)
    assert lab.opened == []


def test_validly_signed_forgeries_from_the_admin_are_all_rejected(lab):  # noqa: F811
    for label, payload, expected in signed_forgeries("mohammad", ADMIN_IP, ADMIN_KEY, 1100.0):
        rejected_with(lab, payload, ADMIN_IP, expected)
    assert lab.opened == []
    assert lab.handle(knock(1100.0), ADMIN_IP)        # and the admin's real knock still works after them
