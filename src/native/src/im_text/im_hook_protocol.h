#pragma once

#include <windows.h>
#include <cstdint>

constexpr uint32_t PS_IM_CACHE_MAGIC = 0x4D495350;
constexpr uint16_t PS_IM_CACHE_VERSION = 1;
constexpr size_t PS_IM_TOP_LEVEL_WINDOW_CHARS = 32;
constexpr size_t PS_IM_EDITOR_RUNTIME_ID_CHARS = 256;
constexpr size_t PS_IM_CONTENT_SHA256_BYTES = 32;
constexpr size_t PS_IM_NONCE_BYTES = 16;

enum PS_IM_VERDICT_ACTION : uint32_t { PsImActionAllow = 1, PsImActionAudit = 2, PsImActionBlock = 3 };
enum PS_IM_LOOKUP_STATE : uint32_t {
    PsImLookupClosed = 0, PsImLookupMatch = 1, PsImLookupMissing = 2,
    PsImLookupStale = 3, PsImLookupExpired = 4, PsImLookupInvalid = 5,
};

#pragma pack(push, 8)
struct PS_IM_CACHE_SLOT {
    volatile LONG64 sequence;
    uint32_t occupied, sessionId, processId, policyGeneration;
    uint64_t processCreateTimeMs, contentRevision, createdAtMonotonicMs, expiresAtMonotonicMs;
    uint32_t action, ruleCount;
    wchar_t topLevelWindow[PS_IM_TOP_LEVEL_WINDOW_CHARS];
    wchar_t editorRuntimeId[PS_IM_EDITOR_RUNTIME_ID_CHARS];
    uint8_t contentSha256[PS_IM_CONTENT_SHA256_BYTES];
};
struct PS_IM_CACHE_HEADER {
    uint32_t magic;
    uint16_t version, headerSize;
    uint32_t capacity, sessionId;
    volatile LONG nextSlot;
    uint8_t nonce[PS_IM_NONCE_BYTES];
};
struct PS_IM_CACHE_QUERY {
    uint32_t sessionId, processId, policyGeneration;
    uint64_t processCreateTimeMs, contentRevision, nowMonotonicMs;
    wchar_t topLevelWindow[PS_IM_TOP_LEVEL_WINDOW_CHARS];
    wchar_t editorRuntimeId[PS_IM_EDITOR_RUNTIME_ID_CHARS];
    uint8_t contentSha256[PS_IM_CONTENT_SHA256_BYTES];
    uint8_t nonce[PS_IM_NONCE_BYTES];
};
struct PS_IM_CACHE_LOOKUP_RESULT { uint32_t state, action, ruleCount; };
#pragma pack(pop)

