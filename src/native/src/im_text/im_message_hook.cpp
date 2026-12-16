#include "im_hook_protocol.h"

#include <windows.h>
#include <strsafe.h>
#include <cstring>

#if defined(_M_IX86)
#pragma comment(linker, "/EXPORT:GetMsgProc=_GetMsgProc@12")
#pragma comment(linker, "/EXPORT:CallWndProc=_CallWndProc@12")
#endif

namespace {

PS_IM_HOOK_CONTEXT* gContext = nullptr;
HANDLE gContextMapping = nullptr;
PS_IM_CACHE_HEADER* gCache = nullptr;
HANDLE gCacheMapping = nullptr;
uint32_t gCacheCapacity = 0;

void CloseMappings() {
    if (gCache) UnmapViewOfFile(gCache);
    if (gCacheMapping) CloseHandle(gCacheMapping);
    if (gContext) UnmapViewOfFile(gContext);
    if (gContextMapping) CloseHandle(gContextMapping);
    gCache = nullptr; gCacheMapping = nullptr; gContext = nullptr; gContextMapping = nullptr; gCacheCapacity = 0;
}

bool EnsureMappings() {
    if (gContext && gCache) return true;
    CloseMappings();
    wchar_t contextName[64]{};
    if (FAILED(StringCchPrintfW(contextName, sizeof(contextName) / sizeof(contextName[0]),
        L"Local\\PersonalSafer-ImHook-%lu", GetCurrentProcessId()))) return false;
    gContextMapping = OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, contextName);
    if (!gContextMapping) return false;
    gContext = static_cast<PS_IM_HOOK_CONTEXT*>(MapViewOfFile(gContextMapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0,
        sizeof(PS_IM_HOOK_CONTEXT)));
    if (!gContext || gContext->magic != PS_IM_HOOK_MAGIC || gContext->version != PS_IM_HOOK_VERSION ||
        gContext->structSize != sizeof(PS_IM_HOOK_CONTEXT) || gContext->processId != GetCurrentProcessId() ||
        gContext->uiThreadId != GetCurrentThreadId()) {
        CloseMappings(); return false;
    }
    gCacheMapping = OpenFileMappingW(FILE_MAP_READ, FALSE, gContext->verdictMappingName);
    if (!gCacheMapping) { CloseMappings(); return false; }
    gCache = static_cast<PS_IM_CACHE_HEADER*>(MapViewOfFile(gCacheMapping, FILE_MAP_READ, 0, 0, 0));
    MEMORY_BASIC_INFORMATION region{};
    if (!gCache || !VirtualQuery(gCache, &region, sizeof(region)) || gCache->magic != PS_IM_CACHE_MAGIC || gCache->version != PS_IM_CACHE_VERSION ||
        gCache->headerSize != sizeof(PS_IM_CACHE_HEADER) || gCache->capacity == 0 || gCache->capacity > 4096 ||
        sizeof(PS_IM_CACHE_HEADER) + static_cast<SIZE_T>(gCache->capacity) * sizeof(PS_IM_CACHE_SLOT) > region.RegionSize ||
        gCache->sessionId != gContext->sessionId || memcmp(gCache->nonce, gContext->nonce, PS_IM_NONCE_BYTES) != 0) {
        CloseMappings(); return false;
    }
    gCacheCapacity = gCache->capacity;
    return true;
}

bool ReadContentBinding(uint64_t& revision, uint8_t (&digest)[PS_IM_CONTENT_SHA256_BYTES], LONG64& epoch) {
    for (int attempt = 0; attempt < 4; ++attempt) {
        const LONG64 before = gContext->contentSequence;
        if (before & 1) continue;
        MemoryBarrier();
        revision = gContext->contentRevision;
        epoch = gContext->boundEpoch;
        memcpy(digest, gContext->contentSha256, sizeof(digest));
        MemoryBarrier();
        if (before == gContext->contentSequence && !(gContext->contentSequence & 1)) return true;
    }
    return false;
}

bool IsBlocked() {
    if (!EnsureMappings()) return false;
    uint64_t revision = 0; uint8_t digest[PS_IM_CONTENT_SHA256_BYTES]{}; LONG64 epoch = 0;
    if (!ReadContentBinding(revision, digest, epoch) ||
        epoch != InterlockedCompareExchange64(&gContext->mutationEpoch, 0, 0)) return gContext->failureMode == PsImFailureBlock;
    auto slots = reinterpret_cast<const PS_IM_CACHE_SLOT*>(reinterpret_cast<const uint8_t*>(gCache) + gCache->headerSize);
    const uint64_t now = GetTickCount64();
    const uint64_t deadline = now + 20;
    const uint32_t published = static_cast<uint32_t>(gCache->nextSlot);
    for (uint32_t offset = 0; offset < gCacheCapacity; ++offset) {
        if ((offset & 31U) == 0 && GetTickCount64() > deadline) return gContext->failureMode == PsImFailureBlock;
        const uint32_t index = (published - 1 - offset) % gCacheCapacity;
        const auto source = &slots[index]; PS_IM_CACHE_SLOT copy{}; bool stable = false;
        for (int attempt = 0; attempt < 4; ++attempt) {
            const LONG64 before = source->sequence;
            if (before & 1) continue;
            MemoryBarrier(); memcpy(&copy, source, sizeof(copy)); MemoryBarrier();
            if (before == source->sequence && !(source->sequence & 1)) { stable = true; break; }
        }
        if (!stable || !copy.occupied || copy.sessionId != gContext->sessionId ||
            copy.processId != gContext->processId || copy.processCreateTimeMs != gContext->processCreateTimeMs ||
            copy.policyGeneration != gContext->policyGeneration || copy.contentRevision != revision ||
            wcscmp(copy.topLevelWindow, gContext->topLevelWindowText) != 0 ||
            wcscmp(copy.editorRuntimeId, gContext->editorRuntimeId) != 0 ||
            memcmp(copy.contentSha256, digest, sizeof(digest)) != 0) continue;
        if (now >= copy.expiresAtMonotonicMs) return gContext->failureMode == PsImFailureBlock;
        if (epoch != InterlockedCompareExchange64(&gContext->mutationEpoch, 0, 0)) return gContext->failureMode == PsImFailureBlock;
        return copy.action == PsImActionBlock;
    }
    return gContext->failureMode == PsImFailureBlock;
}

bool IsSendMessage(const MSG& message) {
    if (reinterpret_cast<uint64_t>(message.hwnd) == gContext->editorWindow &&
        message.message == WM_KEYDOWN && message.wParam == VK_RETURN) {
        if ((GetKeyState(VK_SHIFT) & 0x8000) || (GetKeyState(VK_MENU) & 0x8000)) return false;
        const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
        return gContext->sendGesture == PsImSendCtrlEnter ? ctrl : !ctrl;
    }
    if (reinterpret_cast<uint64_t>(message.hwnd) == gContext->sendWindow &&
        (message.message == WM_LBUTTONDOWN || message.message == WM_LBUTTONUP ||
         (message.message == WM_KEYDOWN && (message.wParam == VK_RETURN || message.wParam == VK_SPACE)))) return true;
    return reinterpret_cast<uint64_t>(message.hwnd) == gContext->topLevelWindow &&
        message.message == WM_COMMAND && LOWORD(message.wParam) == gContext->sendCommandId &&
        HIWORD(message.wParam) == BN_CLICKED;
}

}

extern "C" __declspec(dllexport) LRESULT CALLBACK GetMsgProc(int code, WPARAM wParam, LPARAM lParam) {
    if (code >= 0 && wParam == PM_REMOVE && lParam && EnsureMappings()) {
        auto message = reinterpret_cast<MSG*>(lParam);
        if (message->message == PS_IM_MSG_CONTENT_CHANGED &&
            reinterpret_cast<uint64_t>(message->hwnd) == gContext->topLevelWindow) {
            InterlockedIncrement64(&gContext->mutationEpoch);
            message->message = WM_NULL;
        } else if (IsSendMessage(*message)) {
            if (IsBlocked()) {
                InterlockedIncrement64(&gContext->blockedInputs);
                message->message = WM_NULL; message->wParam = 0; message->lParam = 0;
            } else InterlockedIncrement64(&gContext->allowedInputs);
        }
    }
    return CallNextHookEx(nullptr, code, wParam, lParam);
}

extern "C" __declspec(dllexport) LRESULT CALLBACK CallWndProc(int code, WPARAM wParam, LPARAM lParam) {
    if (code >= 0 && lParam && EnsureMappings()) {
        const auto message = reinterpret_cast<const CWPSTRUCT*>(lParam);
        const bool editorMutation = reinterpret_cast<uint64_t>(message->hwnd) == gContext->editorWindow &&
            (message->message == WM_SETTEXT || message->message == WM_PASTE || message->message == WM_CUT ||
             message->message == WM_CLEAR || message->message == WM_UNDO || message->message == EM_UNDO ||
             message->message == EM_REPLACESEL || message->message == WM_CHAR ||
             (message->message == WM_KEYDOWN && (message->wParam == VK_DELETE || message->wParam == VK_BACK)));
        const auto editor = reinterpret_cast<HWND>(static_cast<uintptr_t>(gContext->editorWindow));
        const bool editorChange = message->hwnd == GetParent(editor) &&
            message->message == WM_COMMAND && HIWORD(message->wParam) == EN_CHANGE &&
            static_cast<uint64_t>(message->lParam) == gContext->editorWindow;
        if (editorMutation || editorChange) {
            InterlockedIncrement64(&gContext->mutationEpoch);
        }
    }
    return CallNextHookEx(nullptr, code, wParam, lParam);
}

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_DETACH) CloseMappings();
    return TRUE;
}
