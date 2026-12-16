# Telegram2DS - Nintendo 3DS / 2DS homebrew prototype

ifeq ($(strip $(DEVKITPRO)),)
$(error "Please set DEVKITPRO in your environment")
endif

include $(DEVKITPRO)/devkitARM/base_rules

TARGET      := Telegram2DS
BUILD       := build
SOURCES     := source
DATA        := assets
INCLUDES    :=

APP_TITLE       := Telegram 2DS
APP_DESCRIPTION := Telegram client interface prototype
APP_AUTHOR      := mathieulosiaux-lab

ARCH       := -march=armv6k -mtune=mpcore -mfloat-abi=hard -mtp=soft
CFLAGS     := -g -Wall -O2 -mword-relocations -ffunction-sections
CFLAGS     += $(ARCH) $(INCLUDE) -D__3DS__
CXXFLAGS   := $(CFLAGS) -fno-rtti -fno-exceptions
ASFLAGS    := -g $(ARCH)
LDFLAGS    := -specs=3dsx.specs -g $(ARCH) -Wl,--gc-sections
LIBS       := -lctru

include $(DEVKITPRO)/devkitARM/3ds_rules
