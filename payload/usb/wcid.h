/* Wire descriptors for the EP0-only WinUSB status function. Included by ep0.c. */
#define WCID_VENDOR_CODE 0x54
#define WCID_IF 2
#define WCID_WINUSB 'W','I','N','U','S','B',0,0
/* Both OS descriptor formats use the same UTF-16LE REG_MULTI_SZ property. */
#define WCID_PROPERTY_NAME \
    'D',0,'e',0,'v',0,'i',0,'c',0,'e',0,'I',0,'n',0,'t',0,'e',0, \
    'r',0,'f',0,'a',0,'c',0,'e',0,'G',0,'U',0,'I',0,'D',0,'s',0,0,0
#define WCID_GUID_LIST \
    '{',0,'C',0,'2',0,'A',0,'E',0,'A',0,'9',0,'0',0,'F',0,'-',0, \
    '3',0,'6',0,'0',0,'B',0,'-',0,'4',0,'6',0,'4',0,'3',0,'-',0, \
    'A',0,'C',0,'F',0,'A',0,'-',0,'0',0,'5',0,'9',0,'7',0, \
    'F',0,'4',0,'3',0,'9',0,'E',0,'C',0,'5',0,'4',0,'}',0,0,0,0,0

static const uint8_t wcid_os2[] = {
    10,0, 0,0, 0,0,3,6, 170,0,             /* set, default configuration */
    8,0, 2,0, WCID_IF,0, 160,0,             /* function subset */
    20,0, 3,0, WCID_WINUSB, 0,0,0,0,0,0,0,0,
    132,0, 4,0, 7,0, 42,0, WCID_PROPERTY_NAME, 80,0, WCID_GUID_LIST
};
static const uint8_t wcid_bos[] = {
    5,15,33,0,1, 28,16,5,0,
    0xdf,0x60,0xdd,0xd8,0x89,0x45,0xc7,0x4c,0x9c,0xd2,0x65,0x9d,0x9e,0x64,0x8a,0x9f,
    0,0,3,6, sizeof wcid_os2,0, WCID_VENDOR_CODE,0
};
#if PAYLOAD_USB_SS
static const uint8_t wcid_ss_bos[] = {
    5,15,50,0,3,
    7,16,2,0x02,0,0,0,
    10,16,3,0,0x0e,0,1,0,0,0,
    28,16,5,0,
    0xdf,0x60,0xdd,0xd8,0x89,0x45,0xc7,0x4c,0x9c,0xd2,0x65,0x9d,0x9e,0x64,0x8a,0x9f,
    0,0,3,6, sizeof wcid_os2,0, WCID_VENDOR_CODE,0
};
_Static_assert(sizeof wcid_ss_bos == 50, "WCID SS BOS wire length");
#endif
static const uint8_t wcid_string[] = {
    18,3, 'M',0,'S',0,'F',0,'T',0,'1',0,'0',0,'0',0, WCID_VENDOR_CODE,0
};
static const uint8_t wcid_compat1[64] = {
    64,0,0,0, 0,1, 4,0, 2,
    [16]=0,1,                               /* CDC IAD, empty compatible ID */
    [40]=WCID_IF,1, WCID_WINUSB
};
static const uint8_t wcid_props1[] = {
    146,0,0,0, 0,1, 5,0, 1,0,
    136,0,0,0, 7,0,0,0, 42,0, WCID_PROPERTY_NAME, 80,0,0,0, WCID_GUID_LIST
};
_Static_assert(sizeof wcid_os2 == 170 && sizeof wcid_bos == 33 &&
               sizeof wcid_string == 18 && sizeof wcid_props1 == 146, "WCID wire lengths");
