#!/usr/bin/env python3
"""Generate the clearsign-wallet Rev A schematic (KiCad 10).

    python3 tools/build_schematic.py [--kicad-symbols DIR]

The schematic is code: change this file and regenerate. Pin assignments live
in MCU_PINS below and are cross-checked against the STM32U585 alternate
function list embedded in KiCad's symbol library.
"""
import argparse
import datetime
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from kigen import Libs, Sheet, uid  # noqa: E402
from sexp import Sym  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HW = os.path.join(ROOT, "hardware")
PROJECT = "clearsign-wallet"
REV = "A"

# --- footprints -------------------------------------------------------------
FP = dict(
    R="Resistor_SMD:R_0603_1608Metric",
    C="Capacitor_SMD:C_0603_1608Metric",
    C0805="Capacitor_SMD:C_0805_2012Metric",
    LED="LED_SMD:LED_0603_1608Metric",
    FB="Inductor_SMD:L_0603_1608Metric",
    FUSE="Fuse:Fuse_1206_3216Metric",
    SW="Button_Switch_THT:SW_PUSH_6mm",
    TP="TestPoint:TestPoint_Pad_D1.0mm",
    JP_OPEN="Jumper:SolderJumper-2_P1.3mm_Open_RoundedPad1.0x1.5mm",
    JP_BRIDGED="Jumper:SolderJumper-2_P1.3mm_Bridged_RoundedPad1.0x1.5mm",
    HOLE="MountingHole:MountingHole_2.2mm_M2",
    USBC="Connector_USB:USB_C_Receptacle_GCT_USB4105-xx-A_16P_TopMnt_Horizontal",
    SOT23="Package_TO_SOT_SMD:SOT-23",
    SOT235="Package_TO_SOT_SMD:SOT-23-5",
    SOT236="Package_TO_SOT_SMD:SOT-23-6",
    LQFP100="Package_QFP:LQFP-100_14x14mm_P0.5mm",
    SOIC8="Package_SO:SOIC-8_3.9x4.9mm_P1.27mm",
    XTAL32="Crystal:Crystal_SMD_3215-2Pin_3.2x1.5mm",
    H1x03="Connector_PinHeader_2.54mm:PinHeader_1x03_P2.54mm_Vertical",
    H1x04="Connector_PinHeader_2.54mm:PinHeader_1x04_P2.54mm_Vertical",
    H1x08="Connector_PinHeader_2.54mm:PinHeader_1x08_P2.54mm_Vertical",
    H2x08="Connector_PinHeader_2.54mm:PinHeader_2x08_P2.54mm_Vertical",
    H2x09="Connector_PinHeader_2.54mm:PinHeader_2x09_P2.54mm_Vertical",
    SWD="Connector_PinHeader_1.27mm:PinHeader_2x05_P1.27mm_Vertical",
)

# --- MCU pin map: pin name -> (net, required alternate function or None) ----
MCU_PINS = {
    # USB FS device
    "PA11": ("USB_DM", "USB_OTG_FS_DM"),
    "PA12": ("USB_DP", "USB_OTG_FS_DP"),
    # Debug
    "PA13": ("SWDIO", "DEBUG_JTMS-SWDIO"),
    "PA14": ("SWCLK", "DEBUG_JTCK-SWCLK"),
    "PB3": ("SWO", "DEBUG_JTDO-SWO"),
    "PA9": ("UART_TX", "USART1_TX"),
    "PA10": ("UART_RX", "USART1_RX"),
    "PH3": ("BOOT0", None),
    "PC14": ("OSC32_IN", "RCC_OSC32_IN"),
    "PC15": ("OSC32_OUT", "RCC_OSC32_OUT"),
    # Display (SPI1 on port E) + flicker-free backlight from the DAC
    "PE13": ("LCD_SCK", "SPI1_SCK"),
    "PE15": ("LCD_MOSI", "SPI1_MOSI"),
    "PE12": ("LCD_CS", None),
    "PE11": ("LCD_DC", None),
    "PE10": ("LCD_RST", None),
    "PA4": ("LCD_BL", "DAC1_OUT1"),
    # Secure element on its own bus (I2C4); nothing else shares it
    "PD12": ("SE_SCL", "I2C4_SCL"),
    "PD13": ("SE_SDA", "I2C4_SDA"),
    "PD14": ("SE_RST", None),
    "PD15": ("SE_PWR_EN_N", None),
    # Buttons (internal pull-ups, active low)
    "PC0": ("BTN_UP", None),
    "PC1": ("BTN_DOWN", None),
    "PC2": ("BTN_OK", None),
    "PC3": ("BTN_CANCEL", None),
    # Camera (DCMI, 8-bit) for QR air-gap; SCCB on I2C1
    "PC6": ("CAM_D0", "DCMI_D0"),
    "PC7": ("CAM_D1", "DCMI_D1"),
    "PC8": ("CAM_D2", "DCMI_D2"),
    "PC9": ("CAM_D3", "DCMI_D3"),
    "PE4": ("CAM_D4", "DCMI_D4"),
    "PD3": ("CAM_D5", "DCMI_D5"),
    "PE5": ("CAM_D6", "DCMI_D6"),
    "PE6": ("CAM_D7", "DCMI_D7"),
    "PD8": ("CAM_HSYNC", "DCMI_HSYNC"),
    "PB7": ("CAM_VSYNC", "DCMI_VSYNC"),
    "PD9": ("CAM_PCLK", "DCMI_PIXCLK"),
    "PA8": ("CAM_XCLK", "RCC_MCO"),
    "PB8": ("CAM_SCL", "I2C1_SCL"),
    "PB9": ("CAM_SDA", "I2C1_SDA"),
    "PD10": ("CAM_PWDN", None),
    "PD11": ("CAM_RST", None),
    # Misc
    "PB0": ("LED_STATUS", None),
    "PC13": ("TAMP_IN1", "TAMP_IN1"),
    "PA0": ("TAMP_IN2", "TAMP_IN2"),
    # Expansion header (SPI2 on PB12-15 for a future microSD / flash)
    "PA1": ("EXP_PA1", None),
    "PA2": ("EXP_PA2", None),
    "PA3": ("EXP_PA3", None),
    "PA5": ("EXP_PA5", "DAC1_OUT2"),
    "PA6": ("EXP_PA6", None),
    "PA7": ("EXP_PA7", None),
    "PB4": ("EXP_PB4", None),
    "PB5": ("EXP_PB5", None),
    "PB10": ("EXP_PB10", None),
    "PB12": ("EXP_PB12", "SPI2_NSS"),
    "PB13": ("EXP_PB13", "SPI2_SCK"),
    "PB14": ("EXP_PB14", "SPI2_MISO"),
    "PB15": ("EXP_PB15", "SPI2_MOSI"),
}


def R(sh, value, at, n1, n2, rot=0, **kw):
    p = sh.part("Device:R", "R", value, at, rot, footprint=FP["R"], **kw)
    sh.conn(p, "1", n1)
    sh.conn(p, "2", n2)
    return p


def C(sh, value, at, n1="+3V3", n2="GND", fp="C", **kw):
    p = sh.part("Device:C", "C", value, at, 0, footprint=FP[fp], **kw)
    sh.conn(p, "1", n1)
    sh.conn(p, "2", n2)
    return p


def TP(sh, net, at):
    p = sh.part("Connector:TestPoint", "TP", net, at, 0, footprint=FP["TP"])
    sh.conn(p, "1", net)
    return p


def JP(sh, at, n1, n2, bridged, name):
    lib = "Jumper:SolderJumper_2_Bridged" if bridged else "Jumper:SolderJumper_2_Open"
    p = sh.part(lib, "JP", name, at, 0, footprint=FP["JP_BRIDGED" if bridged else "JP_OPEN"])
    sh.conn(p, "1", n1)
    sh.conn(p, "2", n2)
    return p


def header(sh, lib, fp, value, at, nets, mpn=None):
    p = sh.part(lib, "J", value, at, 0, footprint=fp, fields={"MPN": mpn} if mpn else None)
    for num, net in nets.items():
        if net is None:
            sh.nc(p, str(num))
        else:
            sh.conn(p, str(num), net)
    return p


# --- sheets -----------------------------------------------------------------
def power_sheet(sh):
    sh.box("USB-C receptacle (USB 2.0 full-speed device)", (20, 20), (185, 135))
    j = sh.part("Connector:USB_C_Receptacle_USB2.0_16P", "J", "USB_C", (60, 70), 0,
                footprint=FP["USBC"], fields={"MPN": "GCT USB4105-GF-A"},
                datasheet="https://gct.co/files/drawings/usb4105.pdf")
    sh.conn(j, "A4", "VBUS_CONN")
    sh.conn(j, "A5", "USB_CC1")
    sh.conn(j, "B5", "USB_CC2")
    for n in ("A6", "B6"):
        sh.conn(j, n, "USB_DP")
    for n in ("A7", "B7"):
        sh.conn(j, n, "USB_DM")
    sh.nc(j, "A8")
    sh.nc(j, "B8")
    sh.conn(j, "A1", "GND")
    sh.conn(j, "SH", "USB_SHIELD")
    R(sh, "5.1k", (110, 50), "USB_CC1", "GND")
    R(sh, "5.1k", (125, 50), "USB_CC2", "GND")
    R(sh, "1M", (50, 115), "USB_SHIELD", "GND")
    C(sh, "4.7nF", (65, 115), "USB_SHIELD", "GND")
    sh.text("CC 5.1k pull-downs = USB-C sink, up to 500 mA at 5 V.\n"
            "Shield tied to GND through 1M || 4.7nF (ESD bleed, no ground loop).", (100, 100))

    u = sh.part("Power_Protection:USBLC6-2SC6", "U", "USBLC6-2SC6", (155, 75), 0,
                footprint=FP["SOT236"], fields={"MPN": "STMicro USBLC6-2SC6"},
                datasheet="https://www.st.com/resource/en/datasheet/usblc6-2.pdf")
    for n in ("1", "6"):
        sh.conn(u, n, "USB_DP")
    for n in ("3", "4"):
        sh.conn(u, n, "USB_DM")
    sh.conn(u, "2", "GND")
    sh.conn(u, "5", "VBUS")
    sh.text("ESD array sits next to the connector:\nI/O1 = D+, I/O2 = D-.", (140, 95))

    sh.box("5 V -> 3.3 V (600 mA LDO)", (195, 20), (400, 135))
    f = sh.part("Device:Polyfuse_Small", "F", "500mA hold", (215, 60), 0, footprint=FP["FUSE"],
                fields={"MPN": "Littelfuse 1206L050YR"})
    sh.conn(f, "1", "VBUS_CONN")
    sh.conn(f, "2", "VBUS")
    reg = sh.part("Regulator_Linear:AP2112K-3.3", "U", "AP2112K-3.3", (280, 60), 0,
                  footprint=FP["SOT235"], fields={"MPN": "Diodes AP2112K-3.3TRG1"},
                  datasheet="https://www.diodes.com/assets/Datasheets/AP2112.pdf")
    sh.conn(reg, "1", "VBUS", turn=True)
    sh.conn(reg, "3", "VBUS", turn=True)
    sh.conn(reg, "2", "GND")
    sh.conn(reg, "5", "+3V3")
    C(sh, "4.7uF", (245, 95), "VBUS", "GND", fp="C0805")
    C(sh, "10uF", (315, 95), "+3V3", "GND", fp="C0805")
    C(sh, "100nF", (330, 95), "+3V3", "GND")
    sh.text("Budget: MCU ~40 mA, LCD backlight <=60 mA,\ncamera ~100 mA, secure element 15 mA peak.\n"
            "Input cap kept <=10 uF (USB inrush limit).", (230, 112))

    d = sh.part("Device:LED", "D", "PWR (dim)", (370, 60), 0, footprint=FP["LED"])
    R(sh, "4.7k", (355, 50), "+3V3", "PWR_LED_A")
    sh.conn(d, "2", "PWR_LED_A")
    sh.conn(d, "1", "GND")
    sh.text("Deliberately dim: ~0.3 mA.\nIt shows through the clear case.", (345, 75))

    sh.box("Power flags, test points, mounting", (20, 145), (400, 210))
    sh.flag("VBUS", (40, 170))
    sh.flag("GND", (60, 170))
    TP(sh, "VBUS", (100, 165))
    TP(sh, "+3V3", (115, 165))
    TP(sh, "GND", (130, 165))
    for i, x in enumerate((200, 220, 240, 260)):
        sh.part("Mechanical:MountingHole", "H", "M2", (x, 170), 0, footprint=FP["HOLE"], in_bom=False)
    sh.text("M2 holes double as the clear-case standoffs.", (195, 185))


def mcu_sheet(sh, libs):
    mx, my = 215, 150
    u = sh.part("MCU_ST_STM32U5:STM32U585VITx", "U", "STM32U585VITx", (mx, my), 0,
                footprint=FP["LQFP100"], fields={"MPN": "STM32U585VIT6"},
                datasheet="https://www.st.com/resource/en/datasheet/stm32u585ai.pdf")
    # cross-check alternate functions against the library symbol
    alts = {}
    for name in MCU_PINS:
        pin = [p for p in u.pins if p["name"] == name]
        assert pin, f"no pin {name}"
    raw = libs.raw("MCU_ST_STM32U5", "STM32U585VITx")

    def collect(x):
        for e in x:
            if isinstance(e, list):
                if e and e[0] == "pin":
                    nm = [q for q in e if isinstance(q, list) and q and q[0] == "name"][0][1]
                    alts[nm] = {q[1] for q in e if isinstance(q, list) and q and q[0] == "alternate"}
                else:
                    collect(e)
    collect(raw)
    nets_seen = {}
    for name, (net, af) in MCU_PINS.items():
        if af and af not in alts[name]:
            raise SystemExit(f"pin map error: {name} has no alternate {af}")
        if net in nets_seen:
            raise SystemExit(f"net {net} on {name} and {nets_seen[net]}")
        nets_seen[net] = name
        sh.conn(u, name, net, stub=2.54)

    # power: VBAT + 5x VDD on one +3V3 rail drawn as a little bus
    top = []
    for p in u.pins:
        if p["name"] in ("VDD", "VBAT"):
            x, y, ang, _ = u.pin_pos(p["num"])
            top.append((x, y, p["num"]))
            sh.connected[(u.ref, p["num"])] = "+3V3"
    top.sort()
    ybus = top[0][1] - 5.08
    for x, y, num in top:
        sh.wire((x, y), (x, ybus), key=f"vdd{num}")
    for (x1, _, a), (x2, _, b) in zip(top, top[1:]):
        sh.wire((x1, ybus), (x2, ybus), key=f"vddbus{a}{b}")
    for x, _, num in top[1:-1]:
        sh.items.append([Sym("junction"), [Sym("at"), x, ybus], [Sym("diameter"), 0],
                         [Sym("color"), 0, 0, 0, 0], [Sym("uuid"), uid(sh.name, "j", num)]])
    x0 = top[0][0]
    sh._attach(x0, ybus, 180, "+3V3", 5.08, "passive", key="vddbus_end")
    sh.conn(u, "VDDA", "+3.3VA", stub=5.08)
    # VDDUSB: up then right so its power symbol clears VDDA's
    x, y, _, _ = u.pin_pos("VDDUSB")
    sh.connected[(u.ref, "73")] = "+3V3"
    sh.wire((x, y), (x, y - 2.54), key="vddusb1")
    sh._attach(x, y - 2.54, 0, "+3V3", 7.62, "passive", key="vddusb2")
    sh.conn(u, "VSS", "GND", stub=2.54)
    sh.conn(u, "VSSA", "GND", stub=7.62)
    sh.conn(u, "VREF+", "+3.3VA", turn=True)
    sh.conn(u, "VREF-", "GND", turn=True)
    sh.conn(u, "VCAP", "VCAP")
    sh.conn(u, "NRST", "NRST", stub=7.62)
    for p in u.pins:
        if (u.ref, p["num"]) not in sh.connected and p["etype"] != "no_connect":
            sh.nc(u, p["num"])

    # decoupling
    sh.box("Decoupling (one 100 nF per VDD pin, placed at the pin)", (20, 20), (175, 70))
    for i in range(5):
        C(sh, "100nF", (30 + i * 12.7, 45))
    C(sh, "4.7uF", (95.25, 45), fp="C0805")
    C(sh, "100nF", (110, 45), "+3V3", "GND")  # VDDUSB
    C(sh, "100nF", (122.5, 45), "+3V3", "GND")  # VBAT
    C(sh, "4.7uF", (140, 45), "VCAP", "GND", fp="C0805", fields={"Note": "VCAP: low-ESR X7R, at pin 48"})
    sh.text("VDD x5 + bulk       VDDUSB   VBAT     VCAP (LDO)", (28, 62))

    sh.box("Analog supply (VDDA / VREF+)", (20, 75), (120, 125))
    fb = sh.part("Device:FerriteBead_Small", "FB", "220R@100MHz", (35, 100), 0, footprint=FP["FB"],
                 fields={"MPN": "Murata BLM18PG221SN1D"})
    sh.conn(fb, "1", "+3V3")
    sh.conn(fb, "2", "+3.3VA")
    C(sh, "1uF", (55, 100), "+3.3VA", "GND")
    C(sh, "100nF", (68, 100), "+3.3VA", "GND")
    C(sh, "100nF", (81, 100), "+3.3VA", "GND", fields={"Note": "at VREF+ pin"})
    sh.flag("+3.3VA", (100, 115))
    sh.text("VREF+ tied to VDDA (DAC reference for\nthe backlight).", (88, 95))

    sh.box("32.768 kHz LSE (RTC / tamper timestamps)", (20, 130), (120, 180))
    y = sh.part("Device:Crystal", "Y", "32.768kHz CL7pF", (65, 150), 0, footprint=FP["XTAL32"],
                fields={"MPN": "Abracon ABS07-32.768KHZ-7-T"})
    sh.conn(y, "1", "OSC32_IN")
    sh.conn(y, "2", "OSC32_OUT")
    C(sh, "8.2pF", (40, 165), "OSC32_IN", "GND", fields={"Note": "C0G"})
    C(sh, "8.2pF", (95, 165), "OSC32_OUT", "GND", fields={"Note": "C0G"})

    sh.box("Reset / bootloader", (20, 185), (120, 240))
    sw = sh.part("Switch:SW_Push", "SW", "RESET", (45, 200), 0, footprint=FP["SW"],
                 fields={"MPN": "Omron B3F-1000"})
    sh.conn(sw, "1", "NRST")
    sh.conn(sw, "2", "GND")
    C(sh, "100nF", (80, 205), "NRST", "GND")
    sw = sh.part("Switch:SW_Push", "SW", "BOOT", (45, 225), 0, footprint=FP["SW"],
                 fields={"MPN": "Omron B3F-1000"})
    sh.conn(sw, "1", "BOOT0")
    sh.conn(sw, "2", "+3V3")
    R(sh, "10k", (95, 225), "BOOT0", "GND")
    sh.text("Hold BOOT + tap RESET = ST ROM USB DFU (dev only;\nproduction locks this with RDP/OB).", (22, 233))

    sh.box("Debug + expansion", (285, 20), (410, 240))
    header(sh, "Connector_Generic:Conn_02x05_Odd_Even", FP["SWD"], "SWD (ARM 10-pin)", (320, 45),
           {1: "+3V3", 2: "SWDIO", 3: "GND", 4: "SWCLK", 5: "GND", 6: "SWO", 7: None, 8: None,
            9: "GND", 10: "NRST"})
    sh.text("ARM Cortex 10-pin 1.27 mm. STLINK-V3MINIE\nSTDC14 cable fits (pins 3-12).", (295, 60))
    header(sh, "Connector_Generic:Conn_01x04", FP["H1x04"], "UART", (320, 85),
           {1: "GND", 2: "UART_TX", 3: "UART_RX", 4: "+3V3"})
    header(sh, "Connector_Generic:Conn_02x08_Odd_Even", FP["H2x08"], "EXPANSION", (320, 130),
           {1: "+3V3", 2: "GND", 3: "EXP_PA1", 4: "EXP_PA2", 5: "EXP_PA3", 6: "EXP_PA5",
            7: "EXP_PA6", 8: "EXP_PA7", 9: "EXP_PB4", 10: "EXP_PB5", 11: "EXP_PB10",
            12: "EXP_PB12", 13: "EXP_PB13", 14: "EXP_PB14", 15: "EXP_PB15", 16: "GND"})
    header(sh, "Connector_Generic:Conn_01x03", FP["H1x03"], "TAMPER", (320, 165),
           {1: "TAMP_IN1", 2: "TAMP_IN2", 3: "GND"})
    sh.text("Case-tamper loop: route a trace through the\nlid seal; firmware wipes the backup-domain\n"
            "key share if the loop breaks (only while powered:\nno coin cell on Rev A).", (295, 175))
    d = sh.part("Device:LED", "D", "STATUS", (345, 212), 0, footprint=FP["LED"])
    R(sh, "1k", (315, 210), "LED_STATUS", "LED_STATUS_A")
    sh.conn(d, "2", "LED_STATUS_A")
    sh.conn(d, "1", "GND")


def security_sheet(sh):
    sh.box("OPTIGA Trust M secure element (I2C4, address 0x30)", (20, 20), (230, 150))
    se = sh.part("clearsign:OPTIGA_Trust_M", "U", "OPTIGA Trust M", (150, 85), 0,
                 footprint="clearsign:Infineon_PG-USON-10-2_3x3mm_P0.5mm_EP2.5x1.7mm",
                 fields={"MPN": "Infineon SLS32AIA010MHUSON10XTMA2"},
                 datasheet="https://www.infineon.com/assets/row/public/documents/30/49/"
                           "infineon-optiga-trust-m-sls32aia-datasheet-en.pdf")
    sh.conn(se, "10", "SE_VCC")
    sh.conn(se, "1", "GND")
    sh.connected[(se.ref, "11")] = "GND"
    sh.conn(se, "3", "SE_SDA")
    sh.conn(se, "8", "SE_SCL")
    sh.conn(se, "9", "SE_RST")
    C(sh, "100nF", (175, 85), "SE_VCC", "GND")
    # high-side switch so firmware can hard power-cycle the SE (datasheet Fig. 4)
    q = sh.part("Transistor_FET:AO3401A", "Q", "AO3401A", (60, 60), 0, footprint=FP["SOT23"],
                fields={"MPN": "AOS AO3401A"})
    sh.conn(q, "1", "SE_GATE")
    sh.conn(q, "2", "+3V3")
    sh.conn(q, "3", "SE_VCC")
    R(sh, "100", (35, 85), "SE_PWR_EN_N", "SE_GATE", rot=90)
    R(sh, "10k", (45, 40), "+3V3", "SE_GATE")
    JP(sh, (90, 40), "+3V3", "SE_VCC", False, "SE_BYPASS")
    R(sh, "4.7k", (105, 70), "+3V3", "SE_SDA")
    R(sh, "4.7k", (118, 70), "+3V3", "SE_SCL")
    sh.text("SE_PWR_EN_N low = SE powered (P-FET, gate pulled up = off at reset).\n"
            "EP (pad 11) to GND + copper pour, per Infineon support.\n"
            "Pull-ups go to +3V3: datasheet specifies <2.5 uA hibernate leakage\n"
            "with SCL/SDA high and VCC off. SE_BYPASS: bring-up only.", (25, 115))

    sh.box("Alternative: Microchip ATECC608B (DNP, address 0x60)", (240, 20), (400, 150))
    at = sh.part("Security:ATECC608B-SSHDA", "U", "ATECC608B-SSHDA", (320, 80), 0,
                 footprint=FP["SOIC8"], dnp=True, fields={"MPN": "ATECC608B-SSHDA-T"},
                 datasheet="https://ww1.microchip.com/downloads/en/DeviceDoc/ATECC608B-CryptoAuthentication-Device-Summary-Data-Sheet-DS40002239A.pdf")
    sh.conn(at, "8", "SE_VCC")
    sh.conn(at, "4", "GND")
    sh.conn(at, "5", "SE_SDA")
    sh.conn(at, "6", "SE_SCL")
    C(sh, "100nF", (350, 80), "SE_VCC", "GND", dnp=True)
    sh.text("SOIC-8: easy to hand-solder, standalone-SE-style.\nTrezor firmware does not drive it: extra work.\n"
            "Shares the SE bus; addresses do not collide.", (250, 110))

    sh.flag("SE_VCC", (200, 40))
    sh.box("Bring-up test points", (20, 160), (230, 200))
    for i, n in enumerate(("SE_VCC", "SE_SDA", "SE_SCL", "SE_RST")):
        TP(sh, n, (40 + i * 20, 175))


def ui_sheet(sh):
    sh.box("Display: 2.0\" IPS 240x320 ST7789V module (Rev A plugs in a Waveshare-style module)",
           (20, 20), (220, 135))
    header(sh, "Connector_Generic:Conn_01x08", FP["H1x08"], "LCD", (60, 70),
           {1: "LCD_VCC", 2: "GND", 3: "LCD_MOSI", 4: "LCD_SCK", 5: "LCD_CS", 6: "LCD_DC",
            7: "LCD_RST", 8: "LCD_BL_IN"})
    sh.text("Order: VCC GND DIN CLK CS DC RST BL.\nVERIFY against the module you buy.", (25, 95))
    JP(sh, (120, 40), "+3V3", "LCD_VCC", True, "LCD_PWR")
    JP(sh, (120, 70), "LCD_BL", "LCD_BL_IN", True, "BL_DAC")
    JP(sh, (120, 95), "+3V3", "LCD_BL_IN", False, "BL_FULL")
    sh.text("Backlight is driven by a DC level from DAC1_OUT1, never PWM:\n"
            "no flicker at any brightness. BL_FULL = cut BL_DAC and\n"
            "bridge this for fixed full brightness.", (100, 108))

    sh.box("Buttons (active low, MCU pull-ups)", (230, 20), (400, 135))
    for i, (n, label) in enumerate((("BTN_UP", "UP"), ("BTN_DOWN", "DOWN"),
                                    ("BTN_OK", "OK"), ("BTN_CANCEL", "CANCEL"))):
        sw = sh.part("Switch:SW_Push", "SW", label, (290, 40 + i * 20), 0, footprint=FP["SW"],
                     fields={"MPN": "Omron B3F-1000"})
        sh.conn(sw, "1", n)
        sh.conn(sw, "2", "GND")
    sh.text("Layout rule: OK and CANCEL go on opposite\nedges so one mis-press can't confirm.", (240, 120))

    sh.box("Camera for QR air-gap: OV2640 module, 2x9 header", (20, 145), (400, 240))
    header(sh, "Connector_Generic:Conn_02x09_Odd_Even", FP["H2x09"], "CAMERA", (90, 185),
           {1: "CAM_VCC", 2: "GND", 3: "CAM_SCL", 4: "CAM_SDA", 5: "CAM_VSYNC", 6: "CAM_HSYNC",
            7: "CAM_PCLK", 8: "CAM_XCLK", 9: "CAM_D7", 10: "CAM_D6", 11: "CAM_D5", 12: "CAM_D4",
            13: "CAM_D3", 14: "CAM_D2", 15: "CAM_D1", 16: "CAM_D0", 17: "CAM_RST", 18: "CAM_PWDN"})
    sh.text("Common OV7670/OV2640 18-pin order:\n3V3 GND SIOC SIOD VSYNC HREF PCLK XCLK\n"
            "D7..D0 RESET PWDN. VERIFY against your module.", (25, 215))
    JP(sh, (190, 160), "+3V3", "CAM_VCC", True, "CAM_PWR")
    R(sh, "4.7k", (220, 185), "+3V3", "CAM_SCL")
    R(sh, "4.7k", (235, 185), "+3V3", "CAM_SDA")
    sh.text("SCCB pull-ups: DNP if the module already has them.\n"
            "XCLK comes from MCO (PA8). Camera is optional:\n"
            "cut CAM_PWR to run USB-only.", (170, 205))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kicad-symbols", default=os.environ.get("KICAD_SYMBOL_DIR", "/usr/share/kicad/symbols"))
    args = ap.parse_args()
    libs = Libs([args.kicad_symbols, os.path.join(HW, "lib")])
    date = datetime.date.today().isoformat()
    refs = {}
    root_uuid = uid("root")
    root = Sheet(PROJECT, "root", f"{PROJECT}.kicad_sch", libs, "clearsign-wallet Rev A", 1, refs)
    sheets = [
        Sheet(PROJECT, "power", "power.kicad_sch", libs, "Power + USB", 2, refs),
        Sheet(PROJECT, "mcu", "mcu.kicad_sch", libs, "MCU (STM32U585)", 3, refs),
        Sheet(PROJECT, "security", "security.kicad_sch", libs, "Secure element", 4, refs),
        Sheet(PROJECT, "ui", "ui.kicad_sch", libs, "Display, buttons, camera", 5, refs),
    ]
    power_sheet(sheets[0])
    mcu_sheet(sheets[1], libs)
    security_sheet(sheets[2])
    ui_sheet(sheets[3])
    root.text(
        "clearsign-wallet Rev A: open hardware wallet, debuggable bring-up board.\n\n"
        "STM32U585 (TrustZone, crypto accel) + OPTIGA Trust M secure element + 2.0\" IPS LCD\n"
        "(DC-dimmed, flicker-free) + 4 buttons + optional OV2640 camera for QR air-gap.\n"
        "No radios. Firmware target: fork of trezor-firmware (BTC, DOGE, ETH + EVM L2s,\n"
        "Hyperliquid via EIP-712, Solana, Monero).\n\n"
        "Rev A rules: every rail and bus has a test point or header, every subsystem can be\n"
        "isolated with a solder jumper, and RDP level 2 is NEVER set on this revision.",
        (30, 110), size=1.8)
    os.makedirs(HW, exist_ok=True)
    problems = []
    for s in sheets:
        s.write(HW, root_uuid, REV, date)
        miss = s.check_unconnected()
        if miss:
            problems.append(f"{s.name}: unconnected {miss}")
    root.write(HW, root_uuid, REV, date, children=sheets)
    write_project(HW)
    write_pinmap(os.path.join(ROOT, "docs", "pinmap.md"))
    write_bom(os.path.join(HW, "bom.csv"), sheets)
    if problems:
        print("\n".join(problems))
        sys.exit(1)
    print("ok:", ", ".join(s.filename for s in [root] + sheets))


def write_project(outdir):
    pro = {
        "meta": {"filename": f"{PROJECT}.kicad_pro", "version": 3},
        "sheets": [[uid("root"), "Root"]] + [[uid("sheet", n), n] for n in ("power", "mcu", "security", "ui")],
        "erc": {"erc_exclusions": [], "meta": {"version": 0}, "pin_map": [],
                "rule_severities": {"single_global_label": "error", "four_way_junction": "ignore"}},
        "schematic": {"legacy_lib_dir": "", "legacy_lib_list": []},
        "boards": [],
        "libraries": {"pinned_footprint_libs": [], "pinned_symbol_libs": []},
    }
    with open(os.path.join(outdir, f"{PROJECT}.kicad_pro"), "w") as f:
        json.dump(pro, f, indent=2)
        f.write("\n")


def write_bom(path, sheets):
    import csv
    rows = {}
    for s in sheets:
        for p in s.parts:
            if p.ref.startswith("#") or not p.footprint or not p.in_bom:
                continue
            key = (p.value, p.footprint, p.fields.get("MPN", ""), "DNP" if p.dnp else "")
            rows.setdefault(key, []).append(p.ref)
    def refkey(r):
        i = len(r.rstrip("0123456789"))
        return (r[:i], int(r[i:] or 0))
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Qty", "References", "Value", "Footprint", "MPN", "Fit"])
        for (val, fp, mpn, dnp), refs in sorted(rows.items(), key=lambda kv: refkey(sorted(kv[1], key=refkey)[0])):
            refs = sorted(refs, key=refkey)
            w.writerow([len(refs), " ".join(refs), val, fp.split(":")[1], mpn, dnp or "fit"])


def write_pinmap(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    groups = {}
    for pin, (net, af) in MCU_PINS.items():
        g = net.split("_")[0]
        groups.setdefault(g, []).append((pin, net, af or ("BOOT0 strap" if pin == "PH3" else "GPIO")))
    lines = ["# STM32U585VIT6 pin map (Rev A)", "",
             "Generated from `MCU_PINS` in `tools/build_schematic.py`. Every alternate function",
             "was checked against KiCad's STM32U585VITx symbol when the schematic was built.", "",
             "| Pin | Net | Function |", "|---|---|---|"]
    for g in groups:
        for pin, net, af in groups[g]:
            lines.append(f"| {pin} | `{net}` | {af} |")
    lines += ["", "Unlisted GPIOs are marked no-connect. HSE (PH0/PH1) is unused: USB runs from",
              "HSI48 trimmed by CRS against USB SOF."]
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
