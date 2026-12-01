# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The DiamaneOS Project
#
# The closed peers the open libraries and the daemon were written against, as path:SHA-256 under the
# vendor tree (vendor/fairphone/FP6/files). The layouts in crates/nicm-abi and crates/libnicm-dsi were read from these
# files of 16.111.0 and checked again against generation 17.43.0, the files pinned here. A different file is a different closed side: the build stops until
# the layouts are checked again and the pin is changed on purpose. The pin check reads this
# file too.
DATAD_PINS := \
    vendor/lib64/libdsi_netctrl.so:1532ce6938c3365e7f0dea072692041f17f92569df386336bc26649cfe7d8766 \
    vendor/lib64/libqdi.so:96671cd0f73bc5fac5282299332bf0e1c335ded44c0170508b201d45671aa9e6 \
    vendor/lib64/libqcrilDataModule.so:033160a2cfe58c76fc885d4f0973d1a58c10259c5b3c1d18f61ee134845b2ee8
