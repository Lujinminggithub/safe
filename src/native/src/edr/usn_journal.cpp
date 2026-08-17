#include "usn_journal.h"

#include <windows.h>
#include <winioctl.h>
#include <algorithm>
#include <string>
#include <vector>

namespace {

constexpr DWORD MALWARE_USN_BUFFER_BYTES = 1024 * 1024;
constexpr ULONG MALWARE_USN_MAX_RECORDS = 4096;

std::wstring ToWide(const Napi::Value& value) {
    const std::u16string input = value.ToString().Utf16Value();
    return std::wstring(input.begin(), input.end());
}

std::string U64String(ULONGLONG value) {
    return std::to_string(value);
}

Napi::Object Failure(Napi::Env env, DWORD error, const char* details, bool reset = false) {
    Napi::Object output = Napi::Object::New(env);
    output.Set("available", false);
    output.Set("reset", reset);
    output.Set("win32Error", error);
    output.Set("details", details);
    output.Set("journalId", "0");
    output.Set("nextUsn", "0");
    output.Set("records", Napi::Array::New(env));
    return output;
}

bool ResolveFileIdPath(HANDLE volume, ULONGLONG fileId, std::wstring* output) {
    FILE_ID_DESCRIPTOR descriptor{};
    descriptor.dwSize = sizeof(descriptor);
    descriptor.Type = FileIdType;
    descriptor.FileId.QuadPart = static_cast<LONGLONG>(fileId);
    HANDLE file = OpenFileById(volume, &descriptor, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, FILE_FLAG_BACKUP_SEMANTICS);
    if (file == INVALID_HANDLE_VALUE) return false;
    std::vector<wchar_t> path(32768);
    const DWORD length = GetFinalPathNameByHandleW(file, path.data(), static_cast<DWORD>(path.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(file);
    if (length == 0 || length >= path.size()) return false;
    output->assign(path.data(), length);
    return true;
}

Napi::Value ReadChanges(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() < 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "MALWARE_USN_INPUT_REQUIRED").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    Napi::Object input = info[0].As<Napi::Object>();
    const std::wstring volumeName = input.Has("volume") ? ToWide(input.Get("volume")) : L"";
    if (volumeName.size() != 2 || volumeName[1] != L':' || !iswalpha(volumeName[0])) {
        return Failure(env, ERROR_INVALID_NAME, "MALWARE_USN_VOLUME_INVALID");
    }
    const std::wstring device = L"\\\\.\\" + volumeName;
    HANDLE volume = CreateFileW(device.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (volume == INVALID_HANDLE_VALUE) return Failure(env, GetLastError(), "MALWARE_USN_VOLUME_OPEN_FAILED");

    USN_JOURNAL_DATA_V0 journal{};
    DWORD returned = 0;
    if (!DeviceIoControl(volume, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &journal, sizeof(journal), &returned, nullptr)) {
        const DWORD error = GetLastError();
        CloseHandle(volume);
        return Failure(env, error, "MALWARE_USN_QUERY_FAILED");
    }
    const ULONGLONG requestedJournal = input.Has("journalId")
        ? _strtoui64(input.Get("journalId").ToString().Utf8Value().c_str(), nullptr, 10) : 0;
    const USN requestedUsn = input.Has("nextUsn")
        ? static_cast<USN>(_strtoi64(input.Get("nextUsn").ToString().Utf8Value().c_str(), nullptr, 10)) : journal.FirstUsn;
    if ((requestedJournal != 0 && requestedJournal != journal.UsnJournalID) || requestedUsn < journal.FirstUsn || requestedUsn > journal.NextUsn) {
        CloseHandle(volume);
        Napi::Object reset = Failure(env, ERROR_JOURNAL_ENTRY_DELETED, "MALWARE_USN_JOURNAL_RESET", true);
        reset.Set("journalId", U64String(journal.UsnJournalID));
        reset.Set("nextUsn", std::to_string(journal.NextUsn));
        return reset;
    }

    ULONG maxRecords = input.Has("maxRecords") ? input.Get("maxRecords").ToNumber().Uint32Value() : MALWARE_USN_MAX_RECORDS;
    maxRecords = std::max<ULONG>(1, std::min<ULONG>(maxRecords, MALWARE_USN_MAX_RECORDS));
    MFT_ENUM_DATA_V0 query{};
    query.StartFileReferenceNumber = 0;
    query.LowUsn = requestedUsn;
    query.HighUsn = journal.NextUsn;
    std::vector<BYTE> buffer(MALWARE_USN_BUFFER_BYTES);
    Napi::Array records = Napi::Array::New(env);
    ULONG count = 0;
    bool more = true;
    while (more && count < maxRecords) {
        returned = 0;
        if (!DeviceIoControl(volume, FSCTL_ENUM_USN_DATA, &query, sizeof(query), buffer.data(),
            static_cast<DWORD>(buffer.size()), &returned, nullptr)) {
            const DWORD error = GetLastError();
            if (error == ERROR_HANDLE_EOF || error == ERROR_NO_MORE_FILES) break;
            CloseHandle(volume);
            return Failure(env, error, "MALWARE_USN_ENUM_FAILED");
        }
        if (returned <= sizeof(ULONGLONG)) break;
        query.StartFileReferenceNumber = *reinterpret_cast<ULONGLONG*>(buffer.data());
        DWORD offset = sizeof(ULONGLONG);
        while (offset + sizeof(USN_RECORD_COMMON_HEADER) <= returned && count < maxRecords) {
            const auto* common = reinterpret_cast<const USN_RECORD_COMMON_HEADER*>(buffer.data() + offset);
            if (common->RecordLength < sizeof(USN_RECORD_COMMON_HEADER) || offset + common->RecordLength > returned) {
                more = false;
                break;
            }
            if (common->MajorVersion == 2 && common->RecordLength >= sizeof(USN_RECORD_V2)) {
                const auto* record = reinterpret_cast<const USN_RECORD_V2*>(common);
                if (record->Usn >= requestedUsn) {
                    std::wstring path;
                    if (ResolveFileIdPath(volume, record->FileReferenceNumber, &path)) {
                        Napi::Object item = Napi::Object::New(env);
                        item.Set("path", Napi::String::New(env, reinterpret_cast<const char16_t*>(path.data()), path.size()));
                        item.Set("usn", std::to_string(record->Usn));
                        item.Set("reason", record->Reason);
                        records.Set(count++, item);
                    }
                }
            }
            offset += common->RecordLength;
        }
    }
    CloseHandle(volume);
    Napi::Object output = Napi::Object::New(env);
    output.Set("available", true);
    output.Set("reset", false);
    output.Set("win32Error", ERROR_SUCCESS);
    output.Set("details", "");
    output.Set("journalId", U64String(journal.UsnJournalID));
    output.Set("nextUsn", std::to_string(journal.NextUsn));
    output.Set("records", records);
    output.Set("truncated", count >= maxRecords);
    return output;
}

Napi::Value EnumerateFixedVolumes(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    const DWORD required = GetLogicalDriveStringsW(0, nullptr);
    if (required == 0 || required > 32768) return Napi::Array::New(env);
    std::vector<wchar_t> buffer(required + 1, L'\0');
    if (GetLogicalDriveStringsW(static_cast<DWORD>(buffer.size()), buffer.data()) == 0) return Napi::Array::New(env);
    Napi::Array output = Napi::Array::New(env);
    uint32_t index = 0;
    for (const wchar_t* drive = buffer.data(); *drive; drive += wcslen(drive) + 1) {
        if (GetDriveTypeW(drive) != DRIVE_FIXED) continue;
        const std::wstring value(drive);
        output.Set(index++, Napi::String::New(env, reinterpret_cast<const char16_t*>(value.data()), value.size()));
    }
    return output;
}

} // namespace

Napi::Object InitEdrUsnJournalAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("readChanges", Napi::Function::New(env, ReadChanges));
    exports.Set("enumerateFixedVolumes", Napi::Function::New(env, EnumerateFixedVolumes));
    return exports;
}
