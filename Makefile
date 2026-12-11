# soter-hide.kpm
#
# 依赖 KernelPatch / KPatch-Next 的 kpm 头文件与 aarch64-none-elf 裸机工具链。
#
#   git clone https://github.com/bmax121/KernelPatch
#   export TARGET_COMPILE=/path/to/arm-gnu-toolchain/bin/aarch64-none-elf-
#   make KP_DIR=/path/to/KernelPatch
#
# 产物：soter-hide.kpm（可重定位 ELF），推到手机后用管理器「内核模块 / KPM」页加载。

ifndef TARGET_COMPILE
    $(error 请先 export TARGET_COMPILE=/path/to/aarch64-none-elf-)
endif

KP_DIR  ?= $(CURDIR)/../KernelPatch
MODULE  := soter-hide.kpm
SRC     := src/main.c
OBJ     := $(MODULE:.kpm=.o)

CC      := $(TARGET_COMPILE)gcc
LD      := $(TARGET_COMPILE)ld

CFLAGS  := -O2 -Wall -Wextra -Wno-unused-parameter \
           -march=armv8-a -mgeneral-regs-only \
           -fno-pic -fno-builtin -fno-stack-protector \
           -fno-asynchronous-unwind-tables -fno-unwind-tables \
           -fno-omit-frame-pointer \
           -nostdinc -nostdlib \
           -I$(KP_DIR)/kpm/include

all: $(MODULE)

$(OBJ): $(SRC)
	$(CC) $(CFLAGS) -c $< -o $@

$(MODULE): $(OBJ)
	$(LD) -r -o $@ $<
	@echo "==> $@  $(shell stat -c %s $@ 2>/dev/null) bytes"

push: $(MODULE)
	adb push $(MODULE) /sdcard/

clean:
	rm -f $(OBJ) $(MODULE)

.PHONY: all push clean