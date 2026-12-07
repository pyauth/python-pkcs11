#include <stddef.h>

#include "cryptoki.h"

static int slot_list_calls;

int test_slot_list_calls(void) {
    return slot_list_calls;
}

static CK_RV initialize(CK_VOID_PTR args) {
    return CKR_OK;
}

static CK_RV finalize(CK_VOID_PTR reserved) {
    return CKR_OK;
}

static CK_RV get_info(CK_INFO_PTR info) {
    *info = (CK_INFO){.cryptokiVersion = {2, 40}};
    return CKR_OK;
}

static CK_RV get_slot_list(CK_BBOOL present, CK_SLOT_ID_PTR slots, CK_ULONG_PTR count) {
    slot_list_calls++;
    if (slots != NULL) {
        slots[0] = 7;
        slots[1] = 42;
    }
    *count = 2;
    return CKR_OK;
}

static CK_RV get_slot_info(CK_SLOT_ID slot_id, CK_SLOT_INFO_PTR info) {
    switch (slot_id) {
        case 7:
            return CKR_DEVICE_ERROR;
        case 42:
            *info = (CK_SLOT_INFO){.hardwareVersion = {1, 2}, .firmwareVersion = {3, 4}};
            return CKR_OK;
        default:
            return CKR_SLOT_ID_INVALID;
    }
}

static CK_RV wait_for_slot_event(CK_FLAGS flags, CK_SLOT_ID_PTR slot_id, CK_VOID_PTR reserved) {
    *slot_id = 42;
    return CKR_OK;
}

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR list) {
    static CK_FUNCTION_LIST functions = {
        .version = {2, 40},
        .C_Initialize = initialize,
        .C_Finalize = finalize,
        .C_GetInfo = get_info,
        .C_GetSlotList = get_slot_list,
        .C_GetSlotInfo = get_slot_info,
        .C_WaitForSlotEvent = wait_for_slot_event,
    };
    *list = &functions;
    return CKR_OK;
}
