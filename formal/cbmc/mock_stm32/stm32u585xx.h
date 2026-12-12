// Minimal RAM-backed STM32U585 CMSIS mock for CBMC formal verification of
// firmware/ports/stm32u585/{boot_gates.h,usb_cdc.c}.
// Bit positions and masks for FLASH_WRP1AR / FLASH_OPTR match
// firmware/third_party/cmsis_u5/upstream/Include/stm32u585xx.h (cross-checked by conformance.py).
#pragma once

#include <stdint.h>

// ---- FLASH option-byte bit definitions (exact STM32U585 values) ----
#define FLASH_OPTR_SRAM_RST_Pos        (15UL)
#define FLASH_OPTR_SRAM_RST_Msk        (0x1UL << FLASH_OPTR_SRAM_RST_Pos)
#define FLASH_OPTR_SRAM_RST            FLASH_OPTR_SRAM_RST_Msk
#define FLASH_OPTR_SWAP_BANK_Pos       (20UL)
#define FLASH_OPTR_SWAP_BANK_Msk       (0x1UL << FLASH_OPTR_SWAP_BANK_Pos)
#define FLASH_OPTR_SWAP_BANK           FLASH_OPTR_SWAP_BANK_Msk
#define FLASH_OPTR_SRAM2_RST_Pos       (25UL)
#define FLASH_OPTR_SRAM2_RST_Msk       (0x1UL << FLASH_OPTR_SRAM2_RST_Pos)
#define FLASH_OPTR_SRAM2_RST           FLASH_OPTR_SRAM2_RST_Msk

#define FLASH_WRP1AR_WRP1A_PSTRT_Pos   (0UL)
#define FLASH_WRP1AR_WRP1A_PSTRT_Msk   (0x7FUL << FLASH_WRP1AR_WRP1A_PSTRT_Pos)
#define FLASH_WRP1AR_WRP1A_PEND_Pos    (16UL)
#define FLASH_WRP1AR_WRP1A_PEND_Msk    (0x7FUL << FLASH_WRP1AR_WRP1A_PEND_Pos)
#define FLASH_WRP1AR_UNLOCK_Pos        (31UL)
#define FLASH_WRP1AR_UNLOCK_Msk        (0x1UL << FLASH_WRP1AR_UNLOCK_Pos)
#define FLASH_WRP1AR_UNLOCK            FLASH_WRP1AR_UNLOCK_Msk

// ---- Cortex-M33 intrinsics / NVIC stubs ----
static inline uint32_t __get_PRIMASK(void) { return 0u; }
static inline void __set_PRIMASK(uint32_t v) { (void)v; }
static inline void __disable_irq(void) {}
static inline void __NOP(void) {}
#define OTG_FS_IRQn 73
static inline void NVIC_SetPriority(int irqn, uint32_t prio) { (void)irqn; (void)prio; }
static inline void NVIC_EnableIRQ(int irqn) { (void)irqn; }

// ---- RCC / PWR / CRS / GPIOA register blocks ----
typedef struct {
    volatile uint32_t CR;
    volatile uint32_t AHB2ENR1;
    volatile uint32_t AHB3ENR;
    volatile uint32_t APB1ENR1;
    volatile uint32_t CCIPR1;
} RCC_TypeDef;

typedef struct {
    volatile uint32_t SVMCR;
} PWR_TypeDef;

typedef struct {
    volatile uint32_t CR;
} CRS_TypeDef;

typedef struct {
    volatile uint32_t MODER;
    volatile uint32_t OTYPER;
    volatile uint32_t OSPEEDR;
    volatile uint32_t PUPDR;
    volatile uint32_t ODR;
    volatile uint32_t BSRR;
    volatile uint32_t AFR[2];
} GPIO_TypeDef;

static RCC_TypeDef mock_rcc;
static PWR_TypeDef mock_pwr;
static CRS_TypeDef mock_crs;
static GPIO_TypeDef mock_gpioa;
static GPIO_TypeDef mock_gpiob;

#define RCC   (&mock_rcc)
#define PWR   (&mock_pwr)
#define CRS   (&mock_crs)
#define GPIOA (&mock_gpioa)
#define GPIOB (&mock_gpiob)

#define RCC_CR_HSI48ON          (1u << 12)
#define RCC_CR_HSI48RDY         (1u << 13)
#define RCC_AHB2ENR1_GPIOAEN    (1u << 0)
#define RCC_AHB2ENR1_OTGEN      (1u << 14)
#define RCC_AHB3ENR_PWREN       (1u << 2)
#define RCC_APB1ENR1_CRSEN      (1u << 24)
#define RCC_CCIPR1_ICLKSEL_Msk  (3u << 26)
#define PWR_SVMCR_USV           (1u << 28)
#define CRS_CR_CEN              (1u << 5)
#define CRS_CR_AUTOTRIMEN       (1u << 6)

// ---- USB_OTG_FS register blocks mapped onto RAM backing buffer ----
typedef struct {
    volatile uint32_t GOTGCTL;
    volatile uint32_t GOTGINT;
    volatile uint32_t GAHBCFG;
    volatile uint32_t GUSBCFG;
    volatile uint32_t GRSTCTL;
    volatile uint32_t GINTSTS;
    volatile uint32_t GINTMSK;
    volatile uint32_t GRXSTSR;
    volatile uint32_t GRXSTSP;
    volatile uint32_t GRXFSIZ;
    volatile uint32_t DIEPTXF0_HNPTXFSIZ;
    volatile uint32_t _pad[53];
    volatile uint32_t GCCFG;
    volatile uint32_t _pad2[47];
    volatile uint32_t DIEPTXF[4];
} USB_OTG_GlobalTypeDef;

typedef struct {
    volatile uint32_t DCFG;
    volatile uint32_t DCTL;
    volatile uint32_t DSTS;
    volatile uint32_t _rsv0;
    volatile uint32_t DIEPMSK;
    volatile uint32_t DOEPMSK;
    volatile uint32_t DAINT;
    volatile uint32_t DAINTMSK;
} USB_OTG_DeviceTypeDef;

typedef struct {
    volatile uint32_t DIEPCTL;
    volatile uint32_t _rsv0;
    volatile uint32_t DIEPINT;
    volatile uint32_t _rsv1;
    volatile uint32_t DIEPTSIZ;
    volatile uint32_t _rsv2;
    volatile uint32_t DTXFSTS;
    volatile uint32_t _rsv3;
} USB_OTG_INEndpointTypeDef;

typedef struct {
    volatile uint32_t DOEPCTL;
    volatile uint32_t _rsv0;
    volatile uint32_t DOEPINT;
    volatile uint32_t _rsv1;
    volatile uint32_t DOEPTSIZ;
    volatile uint32_t _rsv2[3];
} USB_OTG_OUTEndpointTypeDef;

static uint8_t mock_usb_mmio[0x4000];

#define USB_OTG_FS_BASE           ((uintptr_t)mock_usb_mmio)
#define USB_OTG_FS                ((USB_OTG_GlobalTypeDef *)USB_OTG_FS_BASE)
#define USB_OTG_DEVICE_BASE       0x0800u
#define USB_OTG_IN_ENDPOINT_BASE  0x0900u
#define USB_OTG_OUT_ENDPOINT_BASE 0x0B00u
#define USB_OTG_EP_REG_SIZE       0x0020u
#define USB_OTG_PCGCCTL_BASE      0x0E00u
#define USB_OTG_FIFO_BASE         0x1000u
#define USB_OTG_FIFO_SIZE         0x1000u

#define USB_OTG_GOTGCTL_BVALOEN         (1u << 6)
#define USB_OTG_GOTGCTL_BVALOVAL        (1u << 7)
#define USB_OTG_GAHBCFG_GINTMSK         (1u << 0)
#define USB_OTG_GUSBCFG_PHYSEL          (1u << 6)
#define USB_OTG_GUSBCFG_TRDT_Pos        10u
#define USB_OTG_GUSBCFG_TRDT_Msk        (0xFu << 10)
#define USB_OTG_GUSBCFG_FHMOD           (1u << 29)
#define USB_OTG_GUSBCFG_FDMOD           (1u << 30)
#define USB_OTG_GRSTCTL_CSRST           (1u << 0)
#define USB_OTG_GRSTCTL_RXFFLSH         (1u << 4)
#define USB_OTG_GRSTCTL_TXFFLSH         (1u << 5)
#define USB_OTG_GRSTCTL_TXFNUM_Pos      6u
#define USB_OTG_GRSTCTL_AHBIDL          (1u << 31)
#define USB_OTG_GINTSTS_RXFLVL          (1u << 4)
#define USB_OTG_GINTSTS_USBSUSP         (1u << 11)
#define USB_OTG_GINTSTS_USBRST          (1u << 12)
#define USB_OTG_GINTSTS_ENUMDNE         (1u << 13)
#define USB_OTG_GINTSTS_IEPINT          (1u << 18)
#define USB_OTG_GINTSTS_OEPINT          (1u << 19)
#define USB_OTG_GINTSTS_WKUPINT         (1u << 31)
#define USB_OTG_GINTMSK_RXFLVLM         (1u << 4)
#define USB_OTG_GINTMSK_USBSUSPM        (1u << 11)
#define USB_OTG_GINTMSK_USBRST          (1u << 12)
#define USB_OTG_GINTMSK_ENUMDNEM        (1u << 13)
#define USB_OTG_GINTMSK_IEPINT          (1u << 18)
#define USB_OTG_GINTMSK_OEPINT          (1u << 19)
#define USB_OTG_GINTMSK_WUIM            (1u << 31)
#define USB_OTG_GRXSTSP_EPNUM_CHNUM_Msk 0x0000000Fu
#define USB_OTG_GRXSTSP_BCNT_Pos        4u
#define USB_OTG_GRXSTSP_BCNT_Msk        (0x7FFu << 4)
#define USB_OTG_GRXSTSP_PKTSTS_Pos      17u
#define USB_OTG_GRXSTSP_PKTSTS_Msk      (0xFu << 17)
#define USB_OTG_GCCFG_PWRDWN            (1u << 16)
#define USB_OTG_DCFG_DSPD_Msk           (3u << 0)
#define USB_OTG_DCFG_DSPD               USB_OTG_DCFG_DSPD_Msk
#define USB_OTG_DCFG_DAD_Pos            4u
#define USB_OTG_DCFG_DAD_Msk            (0x7Fu << 4)
#define USB_OTG_DCTL_RWUSIG             (1u << 0)
#define USB_OTG_DCTL_SDIS               (1u << 1)
#define USB_OTG_DIEPMSK_XFRCM           (1u << 0)
#define USB_OTG_DOEPMSK_XFRCM           (1u << 0)
#define USB_OTG_DOEPMSK_STUPM           (1u << 3)
#define USB_OTG_DIEPCTL_MPSIZ_Msk       0x7FFu
#define USB_OTG_DIEPCTL_USBAEP          (1u << 15)
#define USB_OTG_DIEPCTL_EPTYP_Pos       18u
#define USB_OTG_DIEPCTL_STALL           (1u << 21)
#define USB_OTG_DIEPCTL_TXFNUM_Pos      22u
#define USB_OTG_DIEPCTL_CNAK            (1u << 26)
#define USB_OTG_DIEPCTL_SNAK            (1u << 27)
#define USB_OTG_DIEPCTL_SD0PID_SEVNFRM  (1u << 28)
#define USB_OTG_DIEPCTL_EPDIS           (1u << 30)
#define USB_OTG_DIEPCTL_EPENA           (1u << 31)
#define USB_OTG_DIEPINT_XFRC            (1u << 0)
#define USB_OTG_DIEPINT_EPDISD          (1u << 1)
#define USB_OTG_DIEPTSIZ_PKTCNT_Pos     19u
#define USB_OTG_DTXFSTS_INEPTFSAV_Msk   0xFFFFu
#define USB_OTG_DOEPCTL_USBAEP          (1u << 15)
#define USB_OTG_DOEPCTL_EPTYP_Pos       18u
#define USB_OTG_DOEPCTL_STALL           (1u << 21)
#define USB_OTG_DOEPCTL_CNAK            (1u << 26)
#define USB_OTG_DOEPCTL_SNAK            (1u << 27)
#define USB_OTG_DOEPCTL_SD0PID_SEVNFRM  (1u << 28)
#define USB_OTG_DOEPCTL_EPENA           (1u << 31)
#define USB_OTG_DOEPINT_XFRC            (1u << 0)
#define USB_OTG_DOEPINT_STUP            (1u << 3)
#define USB_OTG_DOEPTSIZ_PKTCNT_Pos     19u
#define USB_OTG_DOEPTSIZ_RXDPID_Pos     29u
