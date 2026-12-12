// Minimal register-level USB Full-Speed CDC-ACM device on STM32U585 USB_OTG_FS
// (Synopsys DWC2 core, PA11 DM / PA12 DP AF10, 48 MHz HSI48 + CRS SOF sync).
// Works out of the box with Linux cdc_acm (/dev/ttyACM*), macOS, Windows,
// tools/ironbond.py, and Chrome Web Serial (extension/src/device.js).
#include "usb_cdc.h"

#include <string.h>

#include "hw/hw.h"
#include "stm32u585xx.h"

#define USB_DEV ((USB_OTG_DeviceTypeDef *)(USB_OTG_FS_BASE + USB_OTG_DEVICE_BASE))
#define USB_INEP(i) ((USB_OTG_INEndpointTypeDef *)(USB_OTG_FS_BASE + USB_OTG_IN_ENDPOINT_BASE + (i) * USB_OTG_EP_REG_SIZE))
#define USB_OUTEP(i) \
    ((USB_OTG_OUTEndpointTypeDef *)(USB_OTG_FS_BASE + USB_OTG_OUT_ENDPOINT_BASE + (i) * USB_OTG_EP_REG_SIZE))
#define USB_PCGCCTL (*(volatile uint32_t *)(USB_OTG_FS_BASE + USB_OTG_PCGCCTL_BASE))
#define USB_FIFO(i) (*(volatile uint32_t *)(USB_OTG_FS_BASE + USB_OTG_FIFO_BASE + (i) * USB_OTG_FIFO_SIZE))

// Endpoint layout:
//   EP0: Control (64 B)
//   EP1 OUT (0x01) / EP1 IN (0x81): CDC Data Bulk (64 B)
//   EP2 IN (0x82): CDC Comm Interrupt (8 B, unused notifications)
#define EP0_MPS 64u
#define EP1_MPS 64u
#define EP2_MPS 8u

// RX ring buffer (power of 2, holds >1 full Ironbond frame; NAK backpressure
// prevents host overrun when <64 B remain).
#define USB_RX_CAP 2048u
static uint8_t rx_buf[USB_RX_CAP];
static volatile uint16_t rx_head, rx_tail;
static volatile uint8_t rx_overflow;
static volatile bool ep1_out_armed;
static volatile bool ep1_in_busy;
static volatile bool usb_configured;
static volatile bool usb_bl_suspended;
static volatile uint32_t usb_session;
static uint8_t usb_config_val;
static volatile uint8_t ep1_out_halted;
static volatile uint8_t ep1_in_halted;
static volatile uint8_t ep2_in_halted;

// Control transfer state (EP0)
static uint8_t ep0_setup[8];
static const uint8_t *ep0_tx_ptr;
static uint16_t ep0_tx_rem;
static bool ep0_need_zlp;
static uint8_t ep0_scratch[64];
static uint8_t ep0_out_buf[64];
static uint16_t ep0_out_expect;
static uint16_t ep0_out_got;
static uint8_t ep0_out_req;

// CDC line coding default: 115200 8N1
static uint8_t cdc_line_coding[7] = {0x00, 0xC2, 0x01, 0x00, 0x00, 0x00, 0x08};

// ---- USB Descriptors ----
// Open-source test VID:PID (pid.codes 1209:0001). Never spoof commercial wallet IDs.
static const uint8_t dev_desc[18] = {
    18,         // bLength
    0x01,       // bDescriptorType (Device)
    0x00, 0x02, // bcdUSB 2.00
    0x02,       // bDeviceClass (CDC)
    0x02,       // bDeviceSubClass (ACM)
    0x00,       // bDeviceProtocol
    EP0_MPS,    // bMaxPacketSize0
    0x09, 0x12, // idVendor  = 0x1209 (pid.codes)
    0x01, 0x00, // idProduct = 0x0001 (dev/test)
    0x20, 0x00, // bcdDevice = 0.20
    1,          // iManufacturer
    2,          // iProduct
    3,          // iSerialNumber
    1,          // bNumConfigurations
};

static const uint8_t cfg_desc[67] = {
    // Configuration descriptor (9)
    9, 0x02, 67, 0, 2, 1, 0, 0x80, 250,
    // Interface 0: CDC Communication (9)
    9, 0x04, 0, 0, 1, 0x02, 0x02, 0x00, 0,
    // CDC Header Functional Descriptor (5)
    5, 0x24, 0x00, 0x10, 0x01,
    // CDC Call Management Functional Descriptor (5)
    5, 0x24, 0x01, 0x00, 0x01,
    // CDC ACM Functional Descriptor (4): supports line coding & control line state
    4, 0x24, 0x02, 0x02,
    // CDC Union Functional Descriptor (5): master IF 0, slave IF 1
    5, 0x24, 0x06, 0x00, 0x01,
    // Endpoint 0x82 IN Interrupt (7)
    7, 0x05, 0x82, 0x03, EP2_MPS, 0, 16,
    // Interface 1: CDC Data (9)
    9, 0x04, 1, 0, 2, 0x0A, 0x00, 0x00, 0,
    // Endpoint 0x01 OUT Bulk (7)
    7, 0x05, 0x01, 0x02, EP1_MPS, 0, 0,
    // Endpoint 0x81 IN Bulk (7)
    7, 0x05, 0x81, 0x02, EP1_MPS, 0, 0,
};

static const uint8_t str_lang[4] = {4, 0x03, 0x09, 0x04};  // en-US
static const char *const usb_strings[3] = {
    "Ironbond",
    "Ironbond Hardware Wallet",
    "IRONBOND-0001",  // fixed non-fingerprinting serial string
};

// ---- Helpers ----
static uint16_t rx_free_space(void)
{
    uint16_t used = (uint16_t)((rx_head - rx_tail) & (USB_RX_CAP - 1u));
    return (uint16_t)((USB_RX_CAP - 1u) - used);
}

#ifndef USB_SPIN_LIMIT
#define USB_SPIN_LIMIT 200000u
#endif

static void fifo_flush_tx(uint32_t num)
{
    USB_OTG_FS->GRSTCTL = USB_OTG_GRSTCTL_TXFFLSH | (num << USB_OTG_GRSTCTL_TXFNUM_Pos);
    for (uint32_t t = 0; t < USB_SPIN_LIMIT && (USB_OTG_FS->GRSTCTL & USB_OTG_GRSTCTL_TXFFLSH); t++) {
    }
}

static void fifo_flush_rx(void)
{
    USB_OTG_FS->GRSTCTL = USB_OTG_GRSTCTL_RXFFLSH;
    for (uint32_t t = 0; t < USB_SPIN_LIMIT && (USB_OTG_FS->GRSTCTL & USB_OTG_GRSTCTL_RXFFLSH); t++) {
    }
}

static bool fifo_write(uint8_t ep, const uint8_t *data, uint16_t len)
{
    uint16_t words = (uint16_t)((len + 3u) / 4u);
    uint32_t t = 0;
    while ((USB_INEP(ep)->DTXFSTS & USB_OTG_DTXFSTS_INEPTFSAV_Msk) < words) {
        if (++t >= USB_SPIN_LIMIT)
            return false;
    }
    for (uint16_t i = 0; i < len; i += 4u) {
        uint32_t w = 0;
        uint16_t rem = (uint16_t)(len - i);
        memcpy(&w, data + i, rem < 4u ? rem : 4u);
        USB_FIFO(ep) = w;
    }
    return true;
}

// STM32U585 Errata ES0499 §2.25.3: for zero-length IN packets, assert SNAK,
// wait >= 20 AHB cycles, set EPENA, wait >= 15 AHB cycles, then assert CNAK.
static void usb_in_arm_zlp(uint8_t ep)
{
    USB_INEP(ep)->DIEPCTL |= USB_OTG_DIEPCTL_SNAK;
    for (volatile uint32_t i = 0; i < 24u; i++) {
        __NOP();
    }
    USB_INEP(ep)->DIEPTSIZ = (1u << USB_OTG_DIEPTSIZ_PKTCNT_Pos) | 0u;
    USB_INEP(ep)->DIEPCTL |= USB_OTG_DIEPCTL_EPENA;
    for (volatile uint32_t i = 0; i < 20u; i++) {
        __NOP();
    }
    USB_INEP(ep)->DIEPCTL |= USB_OTG_DIEPCTL_CNAK;
}

static void ep0_in_abort(void)
{
    if (USB_INEP(0)->DIEPCTL & USB_OTG_DIEPCTL_EPENA) {
        USB_INEP(0)->DIEPCTL |= USB_OTG_DIEPCTL_SNAK;
        USB_INEP(0)->DIEPCTL |= USB_OTG_DIEPCTL_EPDIS;
        for (uint32_t t = 0; t < USB_SPIN_LIMIT && !(USB_INEP(0)->DIEPINT & USB_OTG_DIEPINT_EPDISD); t++) {
        }
    }
    USB_INEP(0)->DIEPINT = 0xFFFFFFFFu;
    fifo_flush_tx(0u);
}

static void ep0_out_arm(void)
{
    USB_OUTEP(0)->DOEPTSIZ = (3u << USB_OTG_DOEPTSIZ_RXDPID_Pos) | (1u << USB_OTG_DOEPTSIZ_PKTCNT_Pos) | EP0_MPS;
    USB_OUTEP(0)->DOEPCTL |= USB_OTG_DOEPCTL_EPENA | USB_OTG_DOEPCTL_CNAK;
}

static void ep0_stall(void)
{
    ep0_tx_rem = 0;
    ep0_need_zlp = false;
    ep0_out_expect = 0;
    ep0_in_abort();
    USB_INEP(0)->DIEPCTL |= USB_OTG_DIEPCTL_STALL;
    USB_OUTEP(0)->DOEPCTL |= USB_OTG_DOEPCTL_STALL;
    ep0_out_arm();
}

static void ep0_in_send_packet(const uint8_t *data, uint16_t len)
{
    if (len == 0) {
        usb_in_arm_zlp(0u);
        return;
    }
    USB_INEP(0)->DIEPTSIZ = (1u << USB_OTG_DIEPTSIZ_PKTCNT_Pos) | len;
    USB_INEP(0)->DIEPCTL |= USB_OTG_DIEPCTL_EPENA | USB_OTG_DIEPCTL_CNAK;
    if (!fifo_write(0u, data, len))
        ep0_stall();
}

static void ep0_in_start(const uint8_t *data, uint16_t len, uint16_t wlen)
{
    if (len > wlen)
        len = wlen;
    ep0_tx_ptr = data;
    ep0_tx_rem = len;
    ep0_need_zlp = (len > 0 && len < wlen && (len % EP0_MPS) == 0);
    uint16_t chunk = ep0_tx_rem > EP0_MPS ? EP0_MPS : ep0_tx_rem;
    ep0_tx_ptr += chunk;
    ep0_tx_rem = (uint16_t)(ep0_tx_rem - chunk);
    ep0_in_send_packet(data, chunk);
}

static void ep1_out_arm(void)
{
    if (!usb_configured || ep1_out_halted || ep1_out_armed || rx_free_space() < EP1_MPS)
        return;
    ep1_out_armed = true;
    USB_OUTEP(1)->DOEPTSIZ = (1u << USB_OTG_DOEPTSIZ_PKTCNT_Pos) | EP1_MPS;
    USB_OUTEP(1)->DOEPCTL |= USB_OTG_DOEPCTL_EPENA | USB_OTG_DOEPCTL_CNAK;
}

static void ep_in_abort(uint8_t ep)
{
    USB_INEP(ep)->DIEPCTL |= USB_OTG_DIEPCTL_SNAK;
    if (USB_INEP(ep)->DIEPCTL & USB_OTG_DIEPCTL_EPENA) {
        USB_INEP(ep)->DIEPCTL |= USB_OTG_DIEPCTL_EPDIS;
        for (uint32_t t = 0; t < USB_SPIN_LIMIT && !(USB_INEP(ep)->DIEPINT & USB_OTG_DIEPINT_EPDISD); t++) {
        }
        USB_INEP(ep)->DIEPINT = USB_OTG_DIEPINT_EPDISD;
    }
    fifo_flush_tx(ep);
}

static void configure_endpoints(uint8_t cfg)
{
    usb_config_val = cfg;
    ep1_out_halted = 0;
    ep1_in_halted = 0;
    ep2_in_halted = 0;
    if (cfg == 1) {
        bool had_data = usb_configured || rx_head != rx_tail;
        ep_in_abort(1u);
        ep_in_abort(2u);
        // EP1 OUT: Bulk, 64 B, DATA0
        USB_OUTEP(1)->DOEPCTL = USB_OTG_DOEPCTL_SD0PID_SEVNFRM | (2u << USB_OTG_DOEPCTL_EPTYP_Pos) |
                                USB_OTG_DOEPCTL_USBAEP | EP1_MPS;
        // EP1 IN: Bulk, 64 B, TXFIFO 1, DATA0
        USB_INEP(1)->DIEPCTL = USB_OTG_DIEPCTL_SD0PID_SEVNFRM | USB_OTG_DIEPCTL_SNAK |
                               (1u << USB_OTG_DIEPCTL_TXFNUM_Pos) | (2u << USB_OTG_DIEPCTL_EPTYP_Pos) |
                               USB_OTG_DIEPCTL_USBAEP | EP1_MPS;
        // EP2 IN: Interrupt, 8 B, TXFIFO 2, DATA0
        USB_INEP(2)->DIEPCTL = USB_OTG_DIEPCTL_SD0PID_SEVNFRM | USB_OTG_DIEPCTL_SNAK |
                               (2u << USB_OTG_DIEPCTL_TXFNUM_Pos) | (3u << USB_OTG_DIEPCTL_EPTYP_Pos) |
                               USB_OTG_DIEPCTL_USBAEP | EP2_MPS;
        USB_DEV->DAINTMSK = (1u << 0) | (1u << 1) | (1u << 16) | (1u << 17);
        ep1_in_busy = false;
        ep1_out_armed = false;
        rx_head = rx_tail = 0;
        hw_zeroize(rx_buf, sizeof(rx_buf));
        if (had_data)
            rx_overflow = 1;  // discard queued bytes & signal discontinuity on reconfiguration
        usb_configured = true;
        ep1_out_arm();
    } else {
        usb_configured = false;
        ep1_in_busy = false;
        ep1_out_armed = false;
        USB_OUTEP(1)->DOEPCTL |= USB_OTG_DOEPCTL_SNAK;
        ep_in_abort(1u);
        ep_in_abort(2u);
        rx_head = rx_tail = 0;
        hw_zeroize(rx_buf, sizeof(rx_buf));
        rx_overflow = 1;  // signal discontinuity so protocol parser resets
        USB_DEV->DAINTMSK = (1u << 0) | (1u << 16);
    }
}

static void handle_get_descriptor(uint16_t wval, uint16_t wlen)
{
    uint8_t dtype = (uint8_t)(wval >> 8);
    uint8_t dindex = (uint8_t)(wval & 0xFFu);
    if (dtype == 0x01) {
        ep0_in_start(dev_desc, sizeof(dev_desc), wlen);
        return;
    }
    if (dtype == 0x02 && dindex == 0) {
        ep0_in_start(cfg_desc, sizeof(cfg_desc), wlen);
        return;
    }
    if (dtype == 0x03) {
        if (dindex == 0) {
            ep0_in_start(str_lang, sizeof(str_lang), wlen);
            return;
        }
        if (dindex >= 1 && dindex <= 3) {
            const char *s = usb_strings[dindex - 1];
            size_t slen = strlen(s);
            if (2u + 2u * slen > sizeof(ep0_scratch))
                slen = (sizeof(ep0_scratch) - 2u) / 2u;
            ep0_scratch[0] = (uint8_t)(2u + 2u * slen);
            ep0_scratch[1] = 0x03;
            for (size_t i = 0; i < slen; i++) {
                ep0_scratch[2u + 2u * i] = (uint8_t)s[i];
                ep0_scratch[3u + 2u * i] = 0;
            }
            ep0_in_start(ep0_scratch, (uint16_t)(2u + 2u * slen), wlen);
            return;
        }
    }
    ep0_stall();
}

static void handle_setup(void)
{
    uint8_t bm = ep0_setup[0];
    uint8_t req = ep0_setup[1];
    uint16_t wval = (uint16_t)(ep0_setup[2] | ((uint16_t)ep0_setup[3] << 8));
    uint16_t widx = (uint16_t)(ep0_setup[4] | ((uint16_t)ep0_setup[5] << 8));
    uint16_t wlen = (uint16_t)(ep0_setup[6] | ((uint16_t)ep0_setup[7] << 8));
    uint8_t req_type = bm & 0x60u;
    uint8_t recip = bm & 0x1Fu;
    bool dir_in = (bm & 0x80u) != 0u;

    // Abort & flush any abandoned EP0 IN transfer so unconsumed data can never wedge TXFIFO 0.
    ep0_in_abort();
    ep0_tx_rem = 0;
    ep0_need_zlp = false;
    ep0_out_expect = 0;
    ep0_out_got = 0;

    // Host-to-device control write with DATA OUT stage (e.g. CDC SET_LINE_CODING)
    if (!dir_in && wlen > 0) {
        if (req_type == 0x20u && req == 0x20u && wlen <= sizeof(ep0_out_buf)) {
            ep0_out_expect = wlen;
            ep0_out_req = req;
            ep0_out_arm();
            return;
        }
        ep0_stall();
        return;
    }

    if (req_type == 0x00u) {  // Standard request
        switch (req) {
            case 0x00:  // GET_STATUS
                if (!dir_in || wval != 0u || wlen != 2u) {
                    ep0_stall();
                    return;
                }
                ep0_scratch[0] = 0;
                ep0_scratch[1] = 0;
                if (recip == 0x02u) {  // Endpoint status
                    if (widx == 0x00u || widx == 0x80u)
                        ep0_scratch[0] = 0;
                    else if (widx == 0x01u)
                        ep0_scratch[0] = ep1_out_halted;
                    else if (widx == 0x81u)
                        ep0_scratch[0] = ep1_in_halted;
                    else if (widx == 0x82u)
                        ep0_scratch[0] = ep2_in_halted;
                    else {
                        ep0_stall();
                        return;
                    }
                } else if (recip > 0x01u) {
                    ep0_stall();
                    return;
                }
                ep0_in_start(ep0_scratch, 2, wlen);
                return;
            case 0x01:  // CLEAR_FEATURE
            case 0x03:  // SET_FEATURE
                if (dir_in || wlen != 0u || recip != 0x02u || wval != 0u) {
                    ep0_stall();
                    return;
                }
                if (widx == 0x01u) {
                    if (req == 0x03) {
                        ep1_out_halted = 1;
                        USB_OUTEP(1)->DOEPCTL |= USB_OTG_DOEPCTL_STALL;
                    } else {
                        ep1_out_halted = 0;
                        ep1_out_armed = false;
                        USB_OUTEP(1)->DOEPCTL = (USB_OUTEP(1)->DOEPCTL & ~USB_OTG_DOEPCTL_STALL) |
                                                USB_OTG_DOEPCTL_SD0PID_SEVNFRM;
                        ep1_out_arm();
                    }
                    ep0_in_start(NULL, 0, 0);
                    return;
                }
                if (widx == 0x81u) {
                    if (req == 0x03) {
                        ep1_in_halted = 1;
                        USB_INEP(1)->DIEPCTL |= USB_OTG_DIEPCTL_STALL;
                    } else {
                        ep1_in_halted = 0;
                        ep1_in_busy = false;
                        ep_in_abort(1u);
                        USB_INEP(1)->DIEPCTL = (USB_INEP(1)->DIEPCTL & ~USB_OTG_DIEPCTL_STALL) |
                                               USB_OTG_DIEPCTL_SD0PID_SEVNFRM;
                    }
                    ep0_in_start(NULL, 0, 0);
                    return;
                }
                if (widx == 0x82u) {
                    if (req == 0x03) {
                        ep2_in_halted = 1;
                        USB_INEP(2)->DIEPCTL |= USB_OTG_DIEPCTL_STALL;
                    } else {
                        ep2_in_halted = 0;
                        ep_in_abort(2u);
                        USB_INEP(2)->DIEPCTL = (USB_INEP(2)->DIEPCTL & ~USB_OTG_DIEPCTL_STALL) |
                                               USB_OTG_DIEPCTL_SD0PID_SEVNFRM;
                    }
                    ep0_in_start(NULL, 0, 0);
                    return;
                }
                ep0_stall();
                return;
            case 0x05:  // SET_ADDRESS (DWC2: write DAD before Status IN ZLP)
                if (dir_in || wval > 127u || widx != 0u || wlen != 0u) {
                    ep0_stall();
                    return;
                }
                USB_DEV->DCFG = (USB_DEV->DCFG & ~USB_OTG_DCFG_DAD_Msk) |
                                (((uint32_t)(wval & 0x7Fu)) << USB_OTG_DCFG_DAD_Pos);
                ep0_in_start(NULL, 0, 0);
                return;
            case 0x06:  // GET_DESCRIPTOR
                if (!dir_in) {
                    ep0_stall();
                    return;
                }
                handle_get_descriptor(wval, wlen);
                return;
            case 0x08:  // GET_CONFIGURATION
                if (!dir_in || wval != 0u || widx != 0u || wlen != 1u) {
                    ep0_stall();
                    return;
                }
                ep0_scratch[0] = usb_config_val;
                ep0_in_start(ep0_scratch, 1, wlen);
                return;
            case 0x09:  // SET_CONFIGURATION
                if (dir_in || wval > 1u || widx != 0u || wlen != 0u) {
                    ep0_stall();
                    return;
                }
                usb_session++;
                configure_endpoints((uint8_t)wval);
                ep0_in_start(NULL, 0, 0);
                return;
            case 0x0A:  // GET_INTERFACE
                if (!dir_in || wval != 0u || widx > 1u || wlen != 1u) {
                    ep0_stall();
                    return;
                }
                ep0_scratch[0] = 0;
                ep0_in_start(ep0_scratch, 1, wlen);
                return;
            case 0x0B:  // SET_INTERFACE
                if (dir_in || wval != 0u || widx > 1u || wlen != 0u) {
                    ep0_stall();
                    return;
                }
                if (widx == 1u && usb_configured) {
                    USB_OUTEP(1)->DOEPCTL |= USB_OTG_DOEPCTL_SD0PID_SEVNFRM;
                    USB_INEP(1)->DIEPCTL |= USB_OTG_DIEPCTL_SD0PID_SEVNFRM;
                }
                ep0_in_start(NULL, 0, 0);
                return;
            default:
                ep0_stall();
                return;
        }
    }

    if (req_type == 0x20u) {  // CDC Class request
        switch (req) {
            case 0x21:  // GET_LINE_CODING
                if (!dir_in) {
                    ep0_stall();
                    return;
                }
                ep0_in_start(cdc_line_coding, sizeof(cdc_line_coding), wlen);
                return;
            case 0x22:  // SET_CONTROL_LINE_STATE (DTR/RTS)
            case 0x23:  // SEND_BREAK
                if (dir_in || wlen != 0u) {
                    ep0_stall();
                    return;
                }
                ep0_in_start(NULL, 0, 0);
                return;
            default:
                ep0_stall();
                return;
        }
    }

    ep0_stall();
}

static void handle_rxflvl(void)
{
    uint32_t st = USB_OTG_FS->GRXSTSP;
    uint8_t ep = (uint8_t)(st & USB_OTG_GRXSTSP_EPNUM_CHNUM_Msk);
    uint16_t bcnt = (uint16_t)((st & USB_OTG_GRXSTSP_BCNT_Msk) >> USB_OTG_GRXSTSP_BCNT_Pos);
    uint8_t pktsts = (uint8_t)((st & USB_OTG_GRXSTSP_PKTSTS_Msk) >> USB_OTG_GRXSTSP_PKTSTS_Pos);
    uint16_t words = (uint16_t)((bcnt + 3u) / 4u);

    if (pktsts == 6u && ep == 0) {  // SETUP packet
        for (uint16_t i = 0; i < words; i++) {
            uint32_t w = USB_FIFO(0);
            if (i < 2u)
                memcpy(ep0_setup + i * 4u, &w, 4u);
        }
        return;
    }

    if (pktsts == 2u) {  // OUT data packet
        if (ep == 0) {
            for (uint16_t i = 0; i < bcnt; i += 4u) {
                uint32_t w = USB_FIFO(0);
                uint16_t rem = (uint16_t)(bcnt - i);
                uint16_t n = rem < 4u ? rem : 4u;
                for (uint16_t j = 0; j < n; j++) {
                    if (ep0_out_got < sizeof(ep0_out_buf))
                        ep0_out_buf[ep0_out_got++] = (uint8_t)(w >> (8u * j));
                }
            }
            return;
        }
        if (ep == 1 && usb_configured) {
            for (uint16_t i = 0; i < bcnt; i += 4u) {
                uint32_t w = USB_FIFO(0);
                uint16_t rem = (uint16_t)(bcnt - i);
                uint16_t n = rem < 4u ? rem : 4u;
                for (uint16_t j = 0; j < n; j++) {
                    uint8_t b = (uint8_t)(w >> (8u * j));
                    uint16_t next = (uint16_t)((rx_head + 1u) & (USB_RX_CAP - 1u));
                    if (next == rx_tail) {
                        rx_overflow = 1;
                    } else {
                        rx_buf[rx_head] = b;
                        rx_head = next;
                    }
                }
            }
            return;
        }
        for (uint16_t i = 0; i < words; i++)
            (void)USB_FIFO(0);
    }
}

void OTG_FS_IRQHandler(void)
{
    uint32_t gint = USB_OTG_FS->GINTSTS & USB_OTG_FS->GINTMSK;

    if (gint & USB_OTG_GINTSTS_USBSUSP) {
        // Cable unplug or host suspend: invalidate in-flight session epoch, abort any
        // stuck IN TX packets, scrub buffered RX bytes, and turn off the LCD backlight
        // (PB10) to reduce VBUS draw during USB suspend.
        bool was_active = usb_configured || rx_head != rx_tail || ep1_in_busy;
        if (GPIOB->ODR & (1u << 10u)) {
            usb_bl_suspended = true;
            GPIOB->BSRR = (1u << (10u + 16u));
        }
        ep_in_abort(1u);
        ep_in_abort(2u);
        ep1_in_busy = false;
        rx_head = rx_tail = 0;
        hw_zeroize(rx_buf, sizeof(rx_buf));
        if (was_active) {
            usb_session++;
            rx_overflow = 1;
        }
        USB_OTG_FS->GINTSTS = USB_OTG_GINTSTS_USBSUSP;
    }

    if (gint & USB_OTG_GINTSTS_WKUPINT) {
        if (usb_bl_suspended) {
            GPIOB->BSRR = (1u << 10u);
            usb_bl_suspended = false;
        }
        USB_OTG_FS->GINTSTS = USB_OTG_GINTSTS_WKUPINT;
    }

    if (gint & USB_OTG_GINTSTS_USBRST) {
        if (usb_bl_suspended) {
            GPIOB->BSRR = (1u << 10u);
            usb_bl_suspended = false;
        }
        USB_DEV->DCTL &= ~USB_OTG_DCTL_RWUSIG;
        fifo_flush_tx(0x10u);  // flush all TX FIFOs
        for (uint8_t i = 0; i < 4u; i++) {
            USB_INEP(i)->DIEPINT = 0xFFFFFFFFu;
            USB_OUTEP(i)->DOEPINT = 0xFFFFFFFFu;
            USB_OUTEP(i)->DOEPCTL |= USB_OTG_DOEPCTL_SNAK;
        }
        bool was_active = usb_configured || rx_head != rx_tail;
        USB_DEV->DCFG &= ~USB_OTG_DCFG_DAD_Msk;
        usb_configured = false;
        usb_config_val = 0;
        ep1_out_halted = 0;
        ep1_in_halted = 0;
        ep2_in_halted = 0;
        ep1_in_busy = false;
        ep1_out_armed = false;
        ep0_tx_rem = 0;
        ep0_need_zlp = false;
        ep0_out_expect = 0;
        rx_head = rx_tail = 0;
        hw_zeroize(rx_buf, sizeof(rx_buf));
        if (was_active) {
            usb_session++;
            rx_overflow = 1;  // signal discontinuity to foreground reader on mid-session USB reset
        }
        USB_DEV->DAINTMSK = (1u << 0) | (1u << 16);
        USB_DEV->DOEPMSK = USB_OTG_DOEPMSK_XFRCM | USB_OTG_DOEPMSK_STUPM;
        USB_DEV->DIEPMSK = USB_OTG_DIEPMSK_XFRCM;
        ep0_out_arm();
        USB_OTG_FS->GINTSTS = USB_OTG_GINTSTS_USBRST;
    }

    if (gint & USB_OTG_GINTSTS_ENUMDNE) {
        (void)USB_DEV->DSTS;
        USB_INEP(0)->DIEPCTL &= ~USB_OTG_DIEPCTL_MPSIZ_Msk;  // 0 = 64 B on EP0
        USB_OTG_FS->GUSBCFG = (USB_OTG_FS->GUSBCFG & ~USB_OTG_GUSBCFG_TRDT_Msk) | (6u << USB_OTG_GUSBCFG_TRDT_Pos);
        ep0_out_arm();
        USB_OTG_FS->GINTSTS = USB_OTG_GINTSTS_ENUMDNE;
    }

    while (USB_OTG_FS->GINTSTS & USB_OTG_GINTSTS_RXFLVL)
        handle_rxflvl();

    if (gint & USB_OTG_GINTSTS_OEPINT) {
        uint32_t oep = (USB_DEV->DAINT & USB_DEV->DAINTMSK) >> 16;
        if (oep & (1u << 0)) {
            uint32_t intr = USB_OUTEP(0)->DOEPINT;
            USB_OUTEP(0)->DOEPINT = intr;
            if (intr & USB_OTG_DOEPINT_STUP) {
                handle_setup();
            } else if (intr & USB_OTG_DOEPINT_XFRC) {
                if (ep0_out_expect > 0) {
                    if (ep0_out_req == 0x20u && ep0_out_got >= 7u)
                        memcpy(cdc_line_coding, ep0_out_buf, 7u);
                    ep0_out_expect = 0;
                    ep0_in_start(NULL, 0, 0);  // Status IN ZLP
                } else {
                    ep0_out_arm();
                }
            }
        }
        if (oep & (1u << 1)) {
            uint32_t intr = USB_OUTEP(1)->DOEPINT;
            USB_OUTEP(1)->DOEPINT = intr;
            if (intr & USB_OTG_DOEPINT_XFRC) {
                ep1_out_armed = false;
                ep1_out_arm();  // re-arm only if >=64 B free, else NAK until app drains
            }
        }
    }

    if (gint & USB_OTG_GINTSTS_IEPINT) {
        uint32_t iep = USB_DEV->DAINT & USB_DEV->DAINTMSK & 0xFFFFu;
        if (iep & (1u << 0)) {
            uint32_t intr = USB_INEP(0)->DIEPINT;
            USB_INEP(0)->DIEPINT = intr;
            if (intr & USB_OTG_DIEPINT_XFRC) {
                if (ep0_tx_rem > 0) {
                    const uint8_t *p = ep0_tx_ptr;
                    uint16_t chunk = ep0_tx_rem > EP0_MPS ? EP0_MPS : ep0_tx_rem;
                    ep0_tx_ptr += chunk;
                    ep0_tx_rem = (uint16_t)(ep0_tx_rem - chunk);
                    ep0_in_send_packet(p, chunk);
                } else if (ep0_need_zlp) {
                    ep0_need_zlp = false;
                    ep0_in_send_packet(NULL, 0);
                } else {
                    ep0_out_arm();  // ready for Status OUT ZLP or next SETUP
                }
            }
        }
        if (iep & (1u << 1)) {
            uint32_t intr = USB_INEP(1)->DIEPINT;
            USB_INEP(1)->DIEPINT = intr;
            if (intr & USB_OTG_DIEPINT_XFRC)
                ep1_in_busy = false;
        }
    }
}

void usb_cdc_init(void)
{
    // 1. Lift VDDUSB isolation on PA11/PA12 (STM32U5 requires USV=1).
    RCC->AHB3ENR |= RCC_AHB3ENR_PWREN;
    (void)RCC->AHB3ENR;
    PWR->SVMCR |= PWR_SVMCR_USV;

    // 2. Ensure HSI48 is running, enable CRS auto-trim from USB SOF, select HSI48 as ICLK.
    if (!(RCC->CR & RCC_CR_HSI48RDY)) {
        RCC->CR |= RCC_CR_HSI48ON;
        while (!(RCC->CR & RCC_CR_HSI48RDY)) {
        }
    }
    RCC->APB1ENR1 |= RCC_APB1ENR1_CRSEN;
    (void)RCC->APB1ENR1;
    CRS->CR |= CRS_CR_AUTOTRIMEN | CRS_CR_CEN;
    RCC->CCIPR1 &= ~RCC_CCIPR1_ICLKSEL_Msk;  // 00 = HSI48 (48 MHz)

    // 3. Configure PA11 (DM) and PA12 (DP) to AF10, very high speed, no pull.
    RCC->AHB2ENR1 |= RCC_AHB2ENR1_GPIOAEN | RCC_AHB2ENR1_OTGEN;
    (void)RCC->AHB2ENR1;
    for (uint8_t n = 11; n <= 12; n++) {
        GPIOA->MODER = (GPIOA->MODER & ~(3u << (2u * n))) | (2u << (2u * n));
        GPIOA->PUPDR &= ~(3u << (2u * n));
        GPIOA->OTYPER &= ~(1u << n);
        GPIOA->OSPEEDR = (GPIOA->OSPEEDR & ~(3u << (2u * n))) | (3u << (2u * n));
        GPIOA->AFR[1] = (GPIOA->AFR[1] & ~(0xFu << (4u * (n - 8u)))) | (10u << (4u * (n - 8u)));
    }

    // 4. Core soft reset and internal FS PHY selection.
    while (!(USB_OTG_FS->GRSTCTL & USB_OTG_GRSTCTL_AHBIDL)) {
    }
    USB_OTG_FS->GUSBCFG |= USB_OTG_GUSBCFG_PHYSEL;
    USB_OTG_FS->GRSTCTL |= USB_OTG_GRSTCTL_CSRST;
    while (USB_OTG_FS->GRSTCTL & USB_OTG_GRSTCTL_CSRST) {
    }
    while (!(USB_OTG_FS->GRSTCTL & USB_OTG_GRSTCTL_AHBIDL)) {
    }

    // 5. Power up transceiver, disable PA9 VBUS sensing, force B-session valid & device mode.
    USB_PCGCCTL = 0;
    USB_OTG_FS->GCCFG = USB_OTG_GCCFG_PWRDWN;
    USB_OTG_FS->GOTGCTL |= USB_OTG_GOTGCTL_BVALOEN | USB_OTG_GOTGCTL_BVALOVAL;
    USB_OTG_FS->GUSBCFG = (USB_OTG_FS->GUSBCFG & ~(USB_OTG_GUSBCFG_FHMOD | USB_OTG_GUSBCFG_TRDT_Msk)) |
                          USB_OTG_GUSBCFG_FDMOD | (6u << USB_OTG_GUSBCFG_TRDT_Pos);
    hw_delay_ms(25);

    // 6. Full-speed device mode, soft disconnect during FIFO setup (total 288 <= 320 words).
    USB_DEV->DCTL |= USB_OTG_DCTL_SDIS;
    USB_DEV->DCFG = (USB_DEV->DCFG & ~USB_OTG_DCFG_DSPD_Msk) | USB_OTG_DCFG_DSPD;
    USB_OTG_FS->GRXFSIZ = 128u;
    USB_OTG_FS->DIEPTXF0_HNPTXFSIZ = (64u << 16) | 128u;
    USB_OTG_FS->DIEPTXF[0] = (64u << 16) | 192u;
    USB_OTG_FS->DIEPTXF[1] = (32u << 16) | 256u;
    fifo_flush_tx(0x10u);
    fifo_flush_rx();

    USB_DEV->DIEPMSK = 0;
    USB_DEV->DOEPMSK = 0;
    USB_DEV->DAINTMSK = 0;
    USB_OTG_FS->GINTSTS = 0xFFFFFFFFu;
    USB_OTG_FS->GINTMSK = USB_OTG_GINTMSK_USBSUSPM | USB_OTG_GINTMSK_WUIM | USB_OTG_GINTMSK_USBRST |
                          USB_OTG_GINTMSK_ENUMDNEM | USB_OTG_GINTMSK_RXFLVLM | USB_OTG_GINTMSK_IEPINT |
                          USB_OTG_GINTMSK_OEPINT;
    USB_OTG_FS->GAHBCFG = USB_OTG_GAHBCFG_GINTMSK;

    NVIC_SetPriority(OTG_FS_IRQn, 5);
    NVIC_EnableIRQ(OTG_FS_IRQn);

    // 7. Attach D+ 1.5k pull-up so host enumerates immediately.
    USB_DEV->DCTL &= ~USB_OTG_DCTL_SDIS;
}

bool usb_cdc_is_configured(void)
{
    return usb_configured;
}

uint32_t usb_cdc_session_id(void)
{
    return usb_session;
}

static bool ep1_send_packet(const uint8_t *data, uint16_t len, uint32_t expected_session)
{
    uint32_t start = hw_millis();
    while (ep1_in_busy) {
        if (!usb_configured || ep1_in_halted || usb_session != expected_session)
            return false;
        if (hw_millis() - start > 500u) {
            // Host stopped polling EP1 IN: cleanly abort & flush so we don't wedge EP1
            // or deliver a stale packet when the port is later reopened.
            uint32_t pm = __get_PRIMASK();
            __disable_irq();
            ep_in_abort(1u);
            ep1_in_busy = false;
            __set_PRIMASK(pm);
            return false;
        }
    }
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    if (!usb_configured || ep1_in_halted || usb_session != expected_session) {
        __set_PRIMASK(primask);
        return false;
    }
    ep1_in_busy = true;
    bool ok = true;
    if (len == 0) {
        usb_in_arm_zlp(1u);
    } else {
        USB_INEP(1)->DIEPTSIZ = (1u << USB_OTG_DIEPTSIZ_PKTCNT_Pos) | len;
        USB_INEP(1)->DIEPCTL |= USB_OTG_DIEPCTL_EPENA | USB_OTG_DIEPCTL_CNAK;
        ok = fifo_write(1u, data, len);
        if (!ok) {
            ep1_in_busy = false;
            ep_in_abort(1u);
        }
    }
    __set_PRIMASK(primask);
    return ok;
}

int usb_cdc_write_session(const uint8_t *buf, size_t len, uint32_t expected_session)
{
    if (!usb_configured || usb_session != expected_session)
        return -1;
    size_t sent = 0;
    while (sent < len) {
        uint16_t chunk = (uint16_t)(len - sent > EP1_MPS ? EP1_MPS : len - sent);
        if (!ep1_send_packet(buf + sent, chunk, expected_session))
            return -1;
        sent += chunk;
    }
    if (len > 0 && (len % EP1_MPS) == 0) {
        if (!ep1_send_packet(NULL, 0, expected_session))
            return -1;
    }
    return (int)sent;
}

int usb_cdc_write(const uint8_t *buf, size_t len)
{
    return usb_cdc_write_session(buf, len, usb_session);
}

static bool rx_take_overflow(void)
{
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    bool hit = rx_overflow != 0;
    if (hit) {
        rx_tail = rx_head;
        rx_overflow = 0;
        hw_zeroize(rx_buf, sizeof(rx_buf));
        ep1_out_arm();
    }
    __set_PRIMASK(primask);
    return hit;
}

int usb_cdc_read(uint8_t *buf, size_t max, uint32_t timeout_ms)
{
    if (rx_take_overflow())
        return -1;
    size_t n = 0;
    uint32_t start = hw_millis();
    while (n < max) {
        uint32_t primask = __get_PRIMASK();
        __disable_irq();
        if (rx_overflow) {
            rx_tail = rx_head;
            rx_overflow = 0;
            hw_zeroize(rx_buf, sizeof(rx_buf));
            ep1_out_arm();
            __set_PRIMASK(primask);
            return -1;
        }
        bool got = false;
        if (rx_tail != rx_head) {
            buf[n++] = rx_buf[rx_tail];
            rx_buf[rx_tail] = 0;
            rx_tail = (uint16_t)((rx_tail + 1u) & (USB_RX_CAP - 1u));
            if (!ep1_out_armed && rx_free_space() >= EP1_MPS)
                ep1_out_arm();
            got = true;
        }
        __set_PRIMASK(primask);
        if (!got && (n || hw_millis() - start >= timeout_ms))
            break;
    }
    if (rx_take_overflow())
        return -1;
    return (int)n;
}

void usb_cdc_flush_rx(void)
{
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    rx_tail = rx_head;
    rx_overflow = 0;
    hw_zeroize(rx_buf, sizeof(rx_buf));
    if (usb_configured && !ep1_out_armed)
        ep1_out_arm();
    __set_PRIMASK(primask);
}
