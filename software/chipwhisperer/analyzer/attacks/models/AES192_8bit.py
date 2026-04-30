#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# Copyright (c) 2013-2016, NewAE Technology Inc
# All rights reserved.
#
# This file is part of chipwhisperer.

from chipwhisperer.analyzer.attacks.models.AES128_8bit import (
    AES128_8bit,
    AES128_prev,
    AES128_ttable,
    AES128_ttable_dec,
    SBox_output,
)


class AES192_8bit(AES128_8bit):
    _name = 'AES 192'

    def __init__(self, model=SBox_output, bitmask=0xFF):
        super().__init__(model=model, bitmask=bitmask)
        self.numRoundKeys = 12


class AES192_ttable(AES128_ttable):
    _name = 'AES 192'

    def __init__(self, model=SBox_output, bitmask=0xFF):
        super().__init__(model=model, bitmask=bitmask)
        self.numRoundKeys = 12


class AES192_ttable_dec(AES128_ttable_dec):
    _name = 'AES 192'

    def __init__(self, model=SBox_output, bitmask=0xFF):
        super().__init__(model=model, bitmask=bitmask)
        self.numRoundKeys = 12


class AES192_prev(AES128_prev):
    _name = 'AES 192'

    def __init__(self, model=SBox_output, bitmask=0xFF):
        super().__init__(model=model, bitmask=bitmask)
        self.numRoundKeys = 12
