"""
PKCS#11 Slots and Tokens
"""

import unittest

import pkcs11
from pkcs11 import PKCS11Error

from . import LIB, TOKEN, Not, Only, load_test_module


class SlotLookupTests(unittest.TestCase):
    def setUp(self):
        self.vendor, self.lib = load_test_module(self, "slot_lookup")

    def test_get_slot_with_unavailable_neighbor(self):
        slot = self.lib.get_slot(42)
        self.assertEqual(self.vendor.test_slot_list_calls(), 0)
        self.assertIsInstance(slot, pkcs11.Slot)
        self.assertEqual(slot.slot_id, 42)
        self.assertEqual(slot.hardware_version, (1, 2))
        self.assertEqual(slot.firmware_version, (3, 4))
        self.assertEqual(slot.cryptoki_version, (2, 40))
        self.assertFalse(slot.flags & pkcs11.SlotFlag.TOKEN_PRESENT)
        with self.assertRaises(pkcs11.DeviceError):
            self.lib.get_slots()

    def test_get_slot_invalid_id(self):
        with self.assertRaises(pkcs11.SlotIDInvalid):
            self.lib.get_slot(55)

    def test_get_slot_rejects_float_id(self):
        with self.assertRaises(TypeError):
            self.lib.get_slot(42.5)

    def test_get_slot_rejects_out_of_range_id(self):
        for slot_id in (-1, 2**64):
            with self.subTest(slot_id=slot_id), self.assertRaises(OverflowError):
                self.lib.get_slot(slot_id)

    def test_wait_for_slot_event_returns_slot(self):
        slot = self.lib.wait_for_slot_event(blocking=False)
        self.assertIsInstance(slot, pkcs11.Slot)
        self.assertEqual(slot.slot_id, 42)
        self.assertEqual(slot.cryptoki_version, (2, 40))
        self.assertEqual(self.vendor.test_slot_list_calls(), 0)

    def test_slot_operations_after_unload(self):
        pkcs11.unload(self.lib.so)
        for lookup, args in (
            (self.lib.get_slot, (42,)),
            (self.lib.get_slots, ()),
            (self.lib.wait_for_slot_event, (False,)),
        ):
            with (
                self.subTest(method=lookup.__name__),
                self.assertRaisesRegex(PKCS11Error, "has been unloaded"),
            ):
                lookup(*args)


class SlotsAndTokensTests(unittest.TestCase):
    def test_double_initialise(self):
        attempt1 = pkcs11.lib(LIB)
        attempt2 = pkcs11.lib(LIB)
        self.assertIsNotNone(attempt1)
        self.assertIsNotNone(attempt2)
        self.assertIs(attempt1, attempt2)

    def test_nonexistent_lib(self):
        with self.assertRaises(RuntimeError):
            pkcs11.lib("thislibdoesntexist.so")

    def test_get_slot_by_token_slot_id(self):
        lib = pkcs11.lib(LIB)
        token = lib.get_token(token_label=TOKEN)

        slot = lib.get_slot(token.slot.slot_id)

        self.assertEqual(slot.slot_id, token.slot.slot_id)
        self.assertEqual(slot.get_token().serial, token.serial)

    def test_double_initialise_nonexistent_lib(self):
        self.assertIsNotNone(pkcs11.lib(LIB))
        with self.assertRaises(RuntimeError):
            pkcs11.lib("somethingelse.so")

    @Only.softhsm2
    def test_get_slots(self):
        lib = pkcs11.lib(LIB)
        slots = lib.get_slots()

        self.assertEqual(len(slots), 2)
        slot1, _slot2 = slots

        self.assertIsInstance(slot1, pkcs11.Slot)
        self.assertEqual(slot1.flags, pkcs11.SlotFlag.TOKEN_PRESENT)

    def test_get_mechanisms(self):
        lib = pkcs11.lib(LIB)
        slot, *_ = lib.get_slots()
        mechanisms = slot.get_mechanisms()
        self.assertIn(pkcs11.Mechanism.RSA_PKCS, mechanisms)

    def test_reinitialize(self):
        lib = pkcs11.lib(LIB)
        slots = lib.get_slots()
        self.assertGreaterEqual(len(slots), 1)

        lib.reinitialize()

        self.assertTrue(lib.initialized)
        lib = pkcs11.lib(LIB)
        slots = lib.get_slots()
        self.assertGreaterEqual(len(slots), 1)

    def test_finalize(self):
        lib = pkcs11.lib(LIB)
        slots = lib.get_slots()
        self.assertGreaterEqual(len(slots), 1)

        lib.finalize()
        self.assertFalse(lib.initialized)
        self.assertRaises(PKCS11Error, lib.get_slots)

    def test_auto_reinitialise(self):
        lib = pkcs11.lib(LIB)
        lib.finalize()
        self.assertFalse(lib.initialized)
        lib = pkcs11.lib(LIB)
        slots = lib.get_slots()
        self.assertGreaterEqual(len(slots), 1)

    def test_unload_reload(self):
        pkcs11.lib(LIB)
        pkcs11.unload(LIB)

        lib = pkcs11.lib(LIB)
        slots = lib.get_slots()
        self.assertGreaterEqual(len(slots), 1)

    def test_get_mechanism_info(self):
        lib = pkcs11.lib(LIB)
        slot, *_ = lib.get_slots()
        info = slot.get_mechanism_info(pkcs11.Mechanism.RSA_PKCS_OAEP)
        self.assertIsInstance(info, pkcs11.MechanismInfo)

    @Not.nfast  # EC not supported
    @Not.opencryptoki
    def test_get_mechanism_info_ec(self):
        lib = pkcs11.lib(LIB)
        slot, *_ = lib.get_slots()
        info = slot.get_mechanism_info(pkcs11.Mechanism.EC_KEY_PAIR_GEN)
        self.assertIsInstance(info, pkcs11.MechanismInfo)
        self.assertIn(pkcs11.MechanismFlag.EC_NAMEDCURVE, info.flags)

    @Only.softhsm2
    def test_get_tokens(self):
        lib = pkcs11.lib(LIB)

        tokens = lib.get_tokens(token_flags=pkcs11.TokenFlag.RNG)
        self.assertEqual(len(list(tokens)), 2)

        tokens = lib.get_tokens(token_label=TOKEN)
        self.assertEqual(len(list(tokens)), 1)

    @Only.softhsm2
    def test_get_token(self):
        lib = pkcs11.lib(LIB)
        slot, *_ = lib.get_slots()
        token = slot.get_token()

        self.assertIsInstance(token, pkcs11.Token)
        self.assertEqual(token.label, TOKEN)
        self.assertIn(pkcs11.TokenFlag.TOKEN_INITIALIZED, token.flags)
        self.assertIn(pkcs11.TokenFlag.LOGIN_REQUIRED, token.flags)
