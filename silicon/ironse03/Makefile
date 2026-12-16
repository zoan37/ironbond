# IronSE-03 (Rev 3.2 Hardened) — Self-Contained Verification & Synthesis Makefile
# Reuses battle-tested IronSE-02 SPI slave, 8-RO TRNG, and glitch canary from ../ironse02/rtl/

IRONSE02_RTL := ../ironse02/rtl/ironse02_ro_trng.v \
                ../ironse02/rtl/ironse02_glitch_canary.v

IRONSE03_RTL := rtl/ironse03_spi_slave.v \
                rtl/ironse03_puf_1024.v \
                rtl/ironse03_bch255.v \
                rtl/ironse03_efuse_ctrl.v \
                rtl/ironse03_antifuse_ctrl.v \
                rtl/ironse03_vbat_latch.v \
                rtl/ironse03_sha256_masked.v \
                rtl/ironse03_hmac_masked.v \
                rtl/ironse03_shield_prng.v \
                rtl/ironse03_analog_macros.v \
                rtl/ironse03_vault_lockstep.v \
                rtl/ironse03_top.v

ALL_RTL      := $(IRONSE02_RTL) $(IRONSE03_RTL)

.PHONY: all unit e2e e2e-fpga tangnano20k formal synth clean

all: unit e2e formal

unit:
	iverilog -g2012 -DSIMULATION -o /tmp/tb_puf_bch rtl/ironse03_puf_1024.v rtl/ironse03_bch255.v sim/tb_puf_bch.v && vvp /tmp/tb_puf_bch
	iverilog -g2012 -DSIMULATION -o /tmp/tb_efuse_vbat rtl/ironse03_efuse_ctrl.v rtl/ironse03_antifuse_ctrl.v rtl/ironse03_vbat_latch.v sim/tb_efuse_vbat.v && vvp /tmp/tb_efuse_vbat
	iverilog -g2012 -DSIMULATION -o /tmp/tb_sha_hmac rtl/ironse03_sha256_masked.v rtl/ironse03_hmac_masked.v sim/tb_sha_hmac_masked.v && vvp /tmp/tb_sha_hmac

e2e:
	verilator --binary --timing -j 0 -DSIMULATION --Wno-fatal --top-module tb_ironse03 -Mdir /tmp/obj_tb_ironse03 $(ALL_RTL) sim/tb_ironse03.v
	/tmp/obj_tb_ironse03/Vtb_ironse03

e2e-fpga:
	verilator --binary --timing -j 0 -DSIMULATION -DFPGA_TARGET --Wno-fatal --top-module tb_ironse03 -Mdir /tmp/obj_tb_ironse03_fpga rtl/ironse03_fpga_srl.v $(ALL_RTL) sim/tb_ironse03.v
	/tmp/obj_tb_ironse03_fpga/Vtb_ironse03

tangnano20k:
	yosys -p "read_verilog -DLIBRELANE_MACROS -DFPGA_TARGET boards/tangnano20k/ironse03_tangnano20k_top.v boards/tangnano20k/ironse03_fpga_macros.v rtl/ironse03_fpga_srl.v $(filter-out rtl/ironse03_top.v rtl/ironse03_puf_1024.v,$(ALL_RTL)) ../ironse02/rtl/ironse02_uart.v; synth_gowin -top ironse03_tangnano20k_top -family gw2a -nowidelut -noalu -json /tmp/ironse03_tn20k.json"
	nextpnr-himbaechel --json /tmp/ironse03_tn20k.json --write /tmp/ironse03_tn20k_routed.json --device GW2AR-LV18QN88C8/I7 --vopt family=GW2A-18C --vopt cst=boards/tangnano20k/tangnano20k.cst --freq 27 --ignore-loops --timing-allow-fail
	gowin_pack -d GW2A-18C -o /tmp/ironse03_tn20k.fs /tmp/ironse03_tn20k_routed.json

e2e-iverilog:
	iverilog -g2012 -DSIMULATION -o /tmp/tb_ironse03 $(ALL_RTL) sim/tb_ironse03.v && vvp /tmp/tb_ironse03

formal:
	cd formal && ( \
	  sby -f -j 3 ironse03_vault.sby & p1=$$!; \
	  sby -f -j 2 ironse03_system.sby & p2=$$!; \
	  sby -f -j 8 ironse03_ift.sby & p3=$$!; \
	  sby -f -j 2 ironse03_fi.sby & p4=$$!; \
	  sby -f -j 2 ironse03_fi2.sby & p8=$$!; \
	  sby -f -j 2 ironse03_spi.sby & p5=$$!; \
	  sby -f -j 4 ironse03_nvm.sby & p6=$$!; \
	  sby -f -j 6 ironse03_crypto_arith.sby & p7=$$!; \
	  sby -f -j 2 ironse03_vbat.sby & p9=$$!; \
	  sby -f -j 2 ironse03_spi_proto.sby & p10=$$!; \
	  sby -f -j 2 ironse03_shield_prng.sby & p11=$$!; \
	  sby -f -j 2 ironse03_antifuse.sby & p12=$$!; \
	  sby -f -j 2 ironse03_puf.sby & p13=$$!; \
	  wait $$p1 && wait $$p2 && wait $$p3 && wait $$p4 && wait $$p5 && wait $$p6 && wait $$p7 && wait $$p8 && wait $$p9 && wait $$p10 && wait $$p11 && wait $$p12 && wait $$p13)

GF180_LIB ?= /work/gf180_tt_5v00.lib

synth:
	yosys -p "read_liberty -lib $(GF180_LIB); read_verilog -DGF180_ASIC $(ALL_RTL); hierarchy -check -top ironse03_top; synth -top ironse03_top -flatten; dfflibmap -liberty $(GF180_LIB); abc -liberty $(GF180_LIB); opt_clean -purge; stat -liberty $(GF180_LIB)"

clean:
	rm -rf /tmp/tb_puf_bch /tmp/tb_efuse_vbat /tmp/tb_sha_hmac /tmp/tb_ironse03 /tmp/obj_tb_ironse03
	rm -rf formal/ironse03_vault_* formal/ironse03_system_* formal/ironse03_ift_* formal/ironse03_fi_* formal/ironse03_fi2_* formal/ironse03_spi_* formal/ironse03_nvm_* formal/ironse03_crypto_arith_* formal/ironse03_vbat_* formal/ironse03_shield_prng_* formal/ironse03_antifuse_* formal/ironse03_puf_*
