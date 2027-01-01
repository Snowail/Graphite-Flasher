# Build only against the exact corresponding vendor kernel tree and config.
obj-m += an758x_mtd_rw.o
.PHONY: module
module:
	@test -n "$(KDIR)" || (echo "Set KDIR to an independently verified matching vendor kernel build tree"; exit 2)
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" ARCH=arm64 CROSS_COMPILE="$(CROSS_COMPILE)" modules
