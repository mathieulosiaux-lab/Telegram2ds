# Telegram2DS - Nintendo 3DS / 2DS homebrew prototype

ifeq ($(strip $(DEVKITPRO)),)
$(error "Please set DEVKITPRO in your environment")
endif

TARGET := Telegram2DS
BUILD := build
SOURCES := source
DATA := assets
INCLUDES :=

APP_TITLE := Telegram 2DS
APP_DESCRIPTION := Telegram client interface prototype
APP_AUTHOR := mathieulosiaux-lab

# Use the standard libctru build rules for 3DS homebrew.
include $(DEVKITPRO)/libctru/default_makefiles
