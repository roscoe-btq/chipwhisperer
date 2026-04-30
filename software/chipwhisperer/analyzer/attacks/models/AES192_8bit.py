#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# Copyright (c) 2013-2016, NewAE Technology Inc
# All rights reserved.
#
# This file is part of chipwhisperer.

from importlib import import_module

from chipwhisperer.analyzer.attacks.models.AES128_8bit import (
    AES128_8bit,
    AES128_prev,
    AES128_ttable,
    AES128_ttable_dec,
    SBox_output,
)
from chipwhisperer.analyzer.attacks.models.aes.key_schedule import key_schedule_rounds

aes128_leakage = import_module("chipwhisperer.analyzer.attacks.models.AES128_8bit")


def _last_round_key(inpkey):
    return key_schedule_rounds(inpkey, 0, 12)


class AES192Mixin:
    last_round_models = (
        aes128_leakage.InvSBox_output_alt,
        aes128_leakage.LastroundHW,
        aes128_leakage.LastroundStateDiff,
        aes128_leakage.PipelineDiff,
        aes128_leakage.HalfPipelineDiff,
    )

    def process_known_key(self, inpkey):
        if isinstance(self.modelobj, aes128_leakage.LastroundStateDiffAlternate):
            return self.modelobj.shiftrows(_last_round_key(inpkey))
        if isinstance(self.modelobj, self._last_round_models):
            return _last_round_key(inpkey)
        return super().process_known_key(inpkey)


class AES192_8bit(AES192Mixin, AES128_8bit):
    _name = 'AES 192'

    def __init__(self, model=SBox_output, bitmask=0xFF):
        super().__init__(model=model, bitmask=bitmask)
        self.numRoundKeys = 12


class AES192_ttable(AES192Mixin, AES128_ttable):
    _name = 'AES 192'

    def __init__(self, model=SBox_output, bitmask=0xFF):
        super().__init__(model=model, bitmask=bitmask)
        self.numRoundKeys = 12


class AES192_ttable_dec(AES192Mixin, AES128_ttable_dec):
    _name = 'AES 192'

    def __init__(self, model=SBox_output, bitmask=0xFF):
        super().__init__(model=model, bitmask=bitmask)
        self.numRoundKeys = 12


class AES192_prev(AES192Mixin, AES128_prev):
    _name = 'AES 192'

    def __init__(self, model=SBox_output, bitmask=0xFF):
        super().__init__(model=model, bitmask=bitmask)
        self.numRoundKeys = 12


class EightBitAES192LeakageModels:
    """Contains the available leakage models for 8 bit AES192."""

    def new_model(self, model):
        return AES192_8bit(model)

    @property
    def t_table(self):
        """Hamming weight of t-table"""
        return AES192_ttable(aes128_leakage.PtKey_XOR)

    @property
    def t_table_dec(self):
        """Hamming weight of inverse t-table"""
        return AES192_ttable_dec(aes128_leakage.PtKey_XOR)

    @property
    def plaintext_key_xor(self):
        """Hamming weight of 1st round key mix (pt ^ key)"""
        return AES192_8bit(aes128_leakage.PtKey_XOR)

    @property
    def sbox_output(self):
        """Hamming weight of 1st round SBox output"""
        return AES192_8bit(aes128_leakage.SBox_output)

    @property
    def inverse_sbox_output(self):
        """Hamming weight of 1st round InvSBox (for decryption)"""
        return AES192_8bit(aes128_leakage.InvSBox_output)

    @property
    def last_round_state(self):
        """Hamming weight of 11th round state (InvSBox output)"""
        return AES192_8bit(aes128_leakage.LastroundHW)

    @property
    def after_key_mix(self):
        """Hamming weight of 1st round key mix (pt ^ key)"""
        return AES192_8bit(aes128_leakage.PtKey_XOR)

    @property
    def mix_columns_output(self):
        """Hamming weight of 1st round mix columns"""
        return AES192_8bit(aes128_leakage.Mixcolumns_output)

    @property
    def inverse_sbox_output_alt(self):
        "ISbox output with correct key scheduling so it's highlighted in the jupyter callback"
        return AES192_8bit(aes128_leakage.InvSBox_output_alt)

    @property
    def shift_rows_output(self):
        """Hamming weight of shift rows output"""
        return AES192_8bit(aes128_leakage.ShiftColumns_output)

    @property
    def last_round_state_diff(self):
        """Hamming distance between rounds 11 and 12"""
        return AES192_8bit(aes128_leakage.LastroundStateDiff)

    @property
    def pipeline_diff(self):
        """Hamming distance between previous round 11 and current round 11 (for successive encryptions)"""
        return AES192_prev(aes128_leakage.PipelineDiff)

    @property
    def half_pipeline_diff(self):
        """Hamming distance between previous round 12 and current round 11 (for successive encryptions)"""
        return AES192_prev(aes128_leakage.HalfPipelineDiff)

    @property
    def last_round_state_diff_alternate(self):
        """Hamming distance between rounds 11 and 12 (alternate calculation)"""
        return AES192_8bit(aes128_leakage.LastroundStateDiffAlternate)

    @property
    def sbox_in_out_diff(self):
        """Hamming distance between SBox input and output."""
        return AES192_8bit(aes128_leakage.SBoxInOutDiff)

    @property
    def sbox_input_successive(self):
        """Hamming distance between 2 AES sbox inputs"""
        return AES192_8bit(aes128_leakage.SBoxInputSuccessive)

    @property
    def sbox_output_successive(self):
        """Hamming distance between 2 AES sbox outputs"""
        return AES192_8bit(aes128_leakage.SBoxOutputSuccessive)

    @property
    def round_1_2_state_diff_text(self):
        """Hamming distance between AES input and mix columns output"""
        return AES192_8bit(aes128_leakage.Round1Round2StateDiff_Text)

    @property
    def round_1_2_state_diff_key_mix(self):
        """Hamming distance between initial key mix and round 1 key mix"""
        return AES192_8bit(aes128_leakage.Round1Round2StateDiff_KeyMix)

    @property
    def round_1_2_state_diff_sbox(self):
        """Hamming distance between round 1 and round 2 sbox output"""
        return AES192_8bit(aes128_leakage.Round1Round2StateDiff_SBox)
