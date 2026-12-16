#include "im_shared_cache.h"
#include "im_hook_protocol.h"
#include "im_hook_host.h"
#include "im_uia_provider.h"

#include <windows.h>
#include <sddl.h>
#include <bcrypt.h>
#include <aclapi.h>
#include <array>
#include <cstring>
#include <memory>
#include <string>

namespace {
class CacheState {
public:
    ~CacheState() { Close(); }
    bool Open(uint32_t sessionId, const std::wstring& userSid, uint32_t capacity, DWORD& error) {
        if (mapping_) { error = ERROR_ALREADY_EXISTS; return false; }
        std::array<uint8_t, PS_IM_NONCE_BYTES> nonce{};
        if (BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
            error = ERROR_GEN_FAILURE; return false;
        }
        static const wchar_t hex[] = L"0123456789abcdef";
        for (uint8_t value : nonce) { nonceHex_.push_back(hex[value >> 4]); nonceHex_.push_back(hex[value & 0xf]); }
        mappingName_ = L"Local\\PersonalSafer-ImVerdict-" + std::to_wstring(GetCurrentProcessId()) + L"-" + nonceHex_;
        sddl_ = L"D:P(A;;GA;;;SY)(A;;GRGW;;;" + userSid + L")";
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
            error = GetLastError(); return false;
        }
        SECURITY_ATTRIBUTES security{ sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE };
        const uint64_t bytes64 = sizeof(PS_IM_CACHE_HEADER) + static_cast<uint64_t>(capacity) * sizeof(PS_IM_CACHE_SLOT);
        mapping_ = CreateFileMappingW(INVALID_HANDLE_VALUE, &security, PAGE_READWRITE,
            static_cast<DWORD>(bytes64 >> 32), static_cast<DWORD>(bytes64), mappingName_.c_str());
        error = mapping_ ? ERROR_SUCCESS : GetLastError(); LocalFree(descriptor);
        if (!mapping_) return false;
        view_ = static_cast<uint8_t*>(MapViewOfFile(mapping_, FILE_MAP_ALL_ACCESS, 0, 0, static_cast<SIZE_T>(bytes64)));
        if (!view_) { error = GetLastError(); Close(); return false; }
        ZeroMemory(view_, static_cast<SIZE_T>(bytes64));
        header_ = reinterpret_cast<PS_IM_CACHE_HEADER*>(view_);
        slots_ = reinterpret_cast<PS_IM_CACHE_SLOT*>(view_ + sizeof(PS_IM_CACHE_HEADER));
        header_->magic = PS_IM_CACHE_MAGIC; header_->version = PS_IM_CACHE_VERSION;
        header_->headerSize = sizeof(PS_IM_CACHE_HEADER); header_->capacity = capacity; header_->sessionId = sessionId;
        memcpy(header_->nonce, nonce.data(), nonce.size());
        return true;
    }
    void Close() {
        if (view_) UnmapViewOfFile(view_); if (mapping_) CloseHandle(mapping_);
        view_ = nullptr; mapping_ = nullptr; header_ = nullptr; slots_ = nullptr;
        mappingName_.clear(); nonceHex_.clear(); sddl_.clear();
    }
    bool IsOpen() const { return mapping_ && view_; }
    PS_IM_CACHE_HEADER* Header() const { return header_; }
    PS_IM_CACHE_SLOT* Slots() const { return slots_; }
    const std::wstring& MappingName() const { return mappingName_; }
    const std::wstring& NonceHex() const { return nonceHex_; }
    const std::wstring& Sddl() const { return sddl_; }
    HANDLE Handle() const { return mapping_; }
private:
    HANDLE mapping_ = nullptr; uint8_t* view_ = nullptr;
    PS_IM_CACHE_HEADER* header_ = nullptr; PS_IM_CACHE_SLOT* slots_ = nullptr;
    std::wstring mappingName_, nonceHex_, sddl_;
};
std::unique_ptr<CacheState> gCache;

std::wstring Wide(const Napi::Value& value) {
    const auto input = value.As<Napi::String>().Utf16Value();
    return std::wstring(reinterpret_cast<const wchar_t*>(input.data()), input.size());
}
Napi::String Utf16(Napi::Env env, const std::wstring& value) {
    return Napi::String::New(env, reinterpret_cast<const char16_t*>(value.data()), value.size());
}
bool U32(const Napi::Object& input, const char* name, uint32_t& output, bool zero = false) {
    auto value = input.Get(name); if (!value.IsNumber()) return false;
    const double number = value.As<Napi::Number>().DoubleValue();
    if (number < (zero ? 0 : 1) || number > UINT32_MAX || number != static_cast<uint32_t>(number)) return false;
    output = static_cast<uint32_t>(number); return true;
}
bool U64(const Napi::Object& input, const char* name, uint64_t& output, bool zero = false) {
    auto value = input.Get(name); if (!value.IsNumber()) return false;
    const double number = value.As<Napi::Number>().DoubleValue();
    if (number < (zero ? 0 : 1) || number > 9007199254740991.0 || number != static_cast<uint64_t>(number)) return false;
    output = static_cast<uint64_t>(number); return true;
}
bool Hex(const std::string& value, uint8_t* output, size_t bytes) {
    if (value.size() != bytes * 2) return false;
    auto digit=[](char c){ return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1; };
    for (size_t i=0;i<bytes;i++){ int h=digit(value[i*2]),l=digit(value[i*2+1]); if(h<0||l<0)return false; output[i]=uint8_t((h<<4)|l); }
    return true;
}
template<size_t N> bool CopyWide(const std::wstring& value, wchar_t (&output)[N]) {
    if (value.empty() || value.size() >= N) return false; ZeroMemory(output,sizeof(output));
    memcpy(output,value.data(),value.size()*sizeof(wchar_t)); return true;
}
uint32_t Action(const std::string& value) {
    return value=="allow"?PsImActionAllow:value=="audit"?PsImActionAudit:value=="block"?PsImActionBlock:0;
}
std::string ActionName(uint32_t value) {
    return value==PsImActionAllow?"allow":value==PsImActionAudit?"audit":value==PsImActionBlock?"block":"unknown";
}

Napi::Value Create(const Napi::CallbackInfo& info) {
    auto env=info.Env();
    if(gCache&&gCache->IsOpen()){Napi::Error::New(env,"IM_CACHE_ALREADY_OPEN").ThrowAsJavaScriptException();return env.Undefined();}
    if(info.Length()!=1||!info[0].IsObject()){Napi::TypeError::New(env,"IM_CACHE_CREATE_INVALID").ThrowAsJavaScriptException();return env.Undefined();}
    auto input=info[0].As<Napi::Object>(); uint32_t session=0,capacity=0;
    if(!U32(input,"sessionId",session)||!U32(input,"capacity",capacity)||capacity>4096||!input.Get("userSid").IsString()){
        Napi::TypeError::New(env,"IM_CACHE_CREATE_INVALID").ThrowAsJavaScriptException();return env.Undefined();}
    auto sid=Wide(input.Get("userSid")); PSID parsed=nullptr;
    if(sid==L"S-1-1-0"||sid==L"S-1-5-11"||sid==L"S-1-5-32-544"||!ConvertStringSidToSidW(sid.c_str(),&parsed)||!IsValidSid(parsed)){
        if(parsed)LocalFree(parsed);Napi::TypeError::New(env,"IM_CACHE_CREATE_INVALID").ThrowAsJavaScriptException();return env.Undefined();}
    LocalFree(parsed); auto cache=std::make_unique<CacheState>(); DWORD error=0;
    if(!cache->Open(session,sid,capacity,error)){Napi::Error::New(env,"IM_CACHE_CREATE_FAILED:"+std::to_string(error)).ThrowAsJavaScriptException();return env.Undefined();}
    gCache=std::move(cache); auto result=Napi::Object::New(env);
    result.Set("mappingName",Utf16(env,gCache->MappingName()));result.Set("nonce",Utf16(env,gCache->NonceHex()));return result;
}

bool ParseVerdict(const Napi::Object& input, PS_IM_CACHE_SLOT& slot) {
    uint32_t schema=0,session=0,process=0,generation=0,revision=0;uint64_t create=0,created=0,expires=0;
    if(!U32(input,"schemaVersion",schema)||schema!=1||!U32(input,"sessionId",session)||!U32(input,"processId",process)||
       !U64(input,"processCreateTimeMs",create)||!U32(input,"policyGeneration",generation)||!U32(input,"contentRevision",revision,true)||
       !U64(input,"createdAtMonotonicMs",created,true)||!U64(input,"expiresAtMonotonicMs",expires)||expires<=created||
       !input.Get("topLevelWindow").IsString()||!input.Get("editorRuntimeId").IsString()||!input.Get("contentSha256").IsString()||
       !input.Get("action").IsString()||!input.Get("ruleIds").IsArray())return false;
    auto rules=input.Get("ruleIds").As<Napi::Array>();uint32_t action=Action(input.Get("action").As<Napi::String>().Utf8Value());
    if(!action||rules.Length()>32||!CopyWide(Wide(input.Get("topLevelWindow")),slot.topLevelWindow)||
       !CopyWide(Wide(input.Get("editorRuntimeId")),slot.editorRuntimeId)||
       !Hex(input.Get("contentSha256").As<Napi::String>().Utf8Value(),slot.contentSha256,sizeof(slot.contentSha256)))return false;
    for(uint32_t i=0;i<rules.Length();i++)if(!rules.Get(i).IsString()||rules.Get(i).As<Napi::String>().Utf8Value().size()>128)return false;
    slot.occupied=1;slot.sessionId=session;slot.processId=process;slot.policyGeneration=generation;slot.processCreateTimeMs=create;
    slot.contentRevision=revision;slot.createdAtMonotonicMs=created;slot.expiresAtMonotonicMs=expires;slot.action=action;slot.ruleCount=rules.Length();return true;
}
Napi::Value Publish(const Napi::CallbackInfo& info) {
    auto env=info.Env();if(!gCache||!gCache->IsOpen()){Napi::Error::New(env,"IM_CACHE_CLOSED").ThrowAsJavaScriptException();return env.Undefined();}
    PS_IM_CACHE_SLOT value{};if(info.Length()!=1||!info[0].IsObject()||!ParseVerdict(info[0].As<Napi::Object>(),value)||value.sessionId!=gCache->Header()->sessionId){
        Napi::TypeError::New(env,"IM_CACHE_VERDICT_INVALID").ThrowAsJavaScriptException();return env.Undefined();}
    LONG pos=InterlockedIncrement(&gCache->Header()->nextSlot)-1;auto slot=&gCache->Slots()[uint32_t(pos)%gCache->Header()->capacity];
    InterlockedIncrement64(&slot->sequence);LONG64 seq=slot->sequence;
    memcpy(reinterpret_cast<uint8_t*>(slot)+sizeof(slot->sequence),reinterpret_cast<uint8_t*>(&value)+sizeof(value.sequence),sizeof(value)-sizeof(value.sequence));
    MemoryBarrier();InterlockedExchange64(&slot->sequence,seq+1);return Napi::Boolean::New(env,true);
}
bool ParseQuery(const Napi::Object& input,PS_IM_CACHE_QUERY& query){
    uint32_t revision=0;return U32(input,"sessionId",query.sessionId)&&U32(input,"processId",query.processId)&&
      U32(input,"policyGeneration",query.policyGeneration)&&U32(input,"contentRevision",revision,true)&&(query.contentRevision=revision,true)&&
      U64(input,"processCreateTimeMs",query.processCreateTimeMs)&&U64(input,"nowMonotonicMs",query.nowMonotonicMs,true)&&
      input.Get("topLevelWindow").IsString()&&input.Get("editorRuntimeId").IsString()&&input.Get("contentSha256").IsString()&&input.Get("nonce").IsString()&&
      CopyWide(Wide(input.Get("topLevelWindow")),query.topLevelWindow)&&CopyWide(Wide(input.Get("editorRuntimeId")),query.editorRuntimeId)&&
      Hex(input.Get("contentSha256").As<Napi::String>().Utf8Value(),query.contentSha256,sizeof(query.contentSha256))&&
      Hex(input.Get("nonce").As<Napi::String>().Utf8Value(),query.nonce,sizeof(query.nonce));
}
PS_IM_CACHE_LOOKUP_RESULT Lookup(const PS_IM_CACHE_QUERY& query){
    if(!gCache||!gCache->IsOpen())return{PsImLookupClosed,0,0};
    if(memcmp(query.nonce,gCache->Header()->nonce,sizeof(query.nonce))||query.sessionId!=gCache->Header()->sessionId)return{PsImLookupInvalid,0,0};
    bool same=false;const uint32_t published=static_cast<uint32_t>(gCache->Header()->nextSlot);for(uint32_t offset=0;offset<gCache->Header()->capacity;offset++){const uint32_t i=(published-1-offset)%gCache->Header()->capacity;auto source=&gCache->Slots()[i];PS_IM_CACHE_SLOT copy{};bool stable=false;
      for(int n=0;n<4;n++){LONG64 before=source->sequence;if(before&1)continue;MemoryBarrier();memcpy(&copy,source,sizeof(copy));MemoryBarrier();if(before==source->sequence&&!(source->sequence&1)){stable=true;break;}}
      if(!stable||!copy.occupied||copy.processId!=query.processId||copy.processCreateTimeMs!=query.processCreateTimeMs)continue;
      if(wcscmp(copy.topLevelWindow,query.topLevelWindow)||wcscmp(copy.editorRuntimeId,query.editorRuntimeId))continue;same=true;
      if(copy.contentRevision!=query.contentRevision||copy.policyGeneration!=query.policyGeneration||memcmp(copy.contentSha256,query.contentSha256,sizeof(query.contentSha256)))continue;
      if(query.nowMonotonicMs>=copy.expiresAtMonotonicMs)return{PsImLookupExpired,0,0};return{PsImLookupMatch,copy.action,copy.ruleCount};}
    return{same?PsImLookupStale:PsImLookupMissing,0,0};
}
std::string State(uint32_t s){return s==PsImLookupMatch?"match":s==PsImLookupMissing?"missing":s==PsImLookupStale?"stale":s==PsImLookupExpired?"expired":s==PsImLookupInvalid?"invalid":"closed";}
Napi::Value LookupContract(const Napi::CallbackInfo& info){auto env=info.Env();PS_IM_CACHE_LOOKUP_RESULT found{PsImLookupClosed,0,0};PS_IM_CACHE_QUERY query{};
    if(gCache&&gCache->IsOpen())found=info.Length()==1&&info[0].IsObject()&&ParseQuery(info[0].As<Napi::Object>(),query)?Lookup(query):PS_IM_CACHE_LOOKUP_RESULT{PsImLookupInvalid,0,0};
    auto result=Napi::Object::New(env);result.Set("state",State(found.state));if(found.state==PsImLookupMatch){result.Set("action",ActionName(found.action));result.Set("ruleCount",found.ruleCount);}return result;}
Napi::Value Remove(const Napi::CallbackInfo& info){auto env=info.Env();if(!gCache||!gCache->IsOpen()||info.Length()!=2||!info[0].IsNumber()||!info[1].IsNumber())return Napi::Boolean::New(env,false);
    uint32_t pid=info[0].As<Napi::Number>().Uint32Value();uint64_t ct=uint64_t(info[1].As<Napi::Number>().DoubleValue());bool removed=false;
    for(uint32_t i=0;i<gCache->Header()->capacity;i++){auto slot=&gCache->Slots()[i];if(!slot->occupied||slot->processId!=pid||slot->processCreateTimeMs!=ct)continue;InterlockedIncrement64(&slot->sequence);slot->occupied=0;MemoryBarrier();InterlockedIncrement64(&slot->sequence);removed=true;}return Napi::Boolean::New(env,removed);}
Napi::Value Close(const Napi::CallbackInfo& info){if(gCache)gCache->Close();return info.Env().Undefined();}
Napi::Value MonotonicMs(const Napi::CallbackInfo& info) {
    return Napi::Number::New(info.Env(), static_cast<double>(GetTickCount64()));
}
Napi::Value WriteBootstrap(const Napi::CallbackInfo& info) {
    auto env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) { Napi::TypeError::New(env, "IM_BOOTSTRAP_INVALID").ThrowAsJavaScriptException(); return env.Undefined(); }
    auto input = info[0].As<Napi::Object>();
    if (!input.Get("path").IsString() || !input.Get("userSid").IsString() || !input.Get("content").IsBuffer()) {
        Napi::TypeError::New(env, "IM_BOOTSTRAP_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
    }
    const auto path = Wide(input.Get("path")), sid = Wide(input.Get("userSid"));
    PSID parsed = nullptr;
    if (!ConvertStringSidToSidW(sid.c_str(), &parsed) || !IsValidSid(parsed)) {
        if (parsed) LocalFree(parsed); Napi::TypeError::New(env, "IM_BOOTSTRAP_SID_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
    }
    LocalFree(parsed);
    const auto bytes = input.Get("content").As<Napi::Buffer<uint8_t>>();
    if (bytes.Length() == 0 || bytes.Length() > 16384 || path.find(L'\0') != std::wstring::npos) {
        Napi::TypeError::New(env, "IM_BOOTSTRAP_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
    }
    const std::wstring sddl = L"D:P(A;;FA;;;SY)(A;;FR;;;" + sid + L")";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
        Napi::Error::New(env, "IM_BOOTSTRAP_ACL_FAILED").ThrowAsJavaScriptException(); return env.Undefined();
    }
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &security, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    LocalFree(descriptor);
    if (file == INVALID_HANDLE_VALUE) { Napi::Error::New(env, "IM_BOOTSTRAP_CREATE_FAILED").ThrowAsJavaScriptException(); return env.Undefined(); }
    DWORD written = 0;
    const bool ok = WriteFile(file, bytes.Data(), static_cast<DWORD>(bytes.Length()), &written, nullptr) && written == bytes.Length() && FlushFileBuffers(file);
    CloseHandle(file);
    if (!ok) { DeleteFileW(path.c_str()); Napi::Error::New(env, "IM_BOOTSTRAP_WRITE_FAILED").ThrowAsJavaScriptException(); }
    return Napi::Boolean::New(env, ok);
}
Napi::Value Security(const Napi::CallbackInfo& info){
    auto env=info.Env();if(!gCache||!gCache->IsOpen())return Napi::String::New(env,"");
    PSECURITY_DESCRIPTOR descriptor=nullptr;PACL dacl=nullptr;
    DWORD status=GetSecurityInfo(gCache->Handle(),SE_KERNEL_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,&dacl,nullptr,&descriptor);
    if(status!=ERROR_SUCCESS||!descriptor){Napi::Error::New(env,"IM_CACHE_SECURITY_READ_FAILED:"+std::to_string(status)).ThrowAsJavaScriptException();return env.Undefined();}
    LPWSTR text=nullptr;ULONG length=0;
    if(!ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor,SDDL_REVISION_1,DACL_SECURITY_INFORMATION,&text,&length)){
        status=GetLastError();LocalFree(descriptor);Napi::Error::New(env,"IM_CACHE_SECURITY_READ_FAILED:"+std::to_string(status)).ThrowAsJavaScriptException();return env.Undefined();}
    std::wstring value(text);LocalFree(text);LocalFree(descriptor);return Utf16(env,value);
}
}

Napi::Object InitImTextAddon(Napi::Env env,Napi::Object exports){exports.Set("monotonicMs",Napi::Function::New(env,MonotonicMs));exports.Set("writeBootstrap",Napi::Function::New(env,WriteBootstrap));auto cache=Napi::Object::New(env);cache.Set("create",Napi::Function::New(env,Create));cache.Set("publish",Napi::Function::New(env,Publish));cache.Set("lookupForContract",Napi::Function::New(env,LookupContract));cache.Set("remove",Napi::Function::New(env,Remove));cache.Set("close",Napi::Function::New(env,Close));cache.Set("securityForContract",Napi::Function::New(env,Security));exports.Set("cache",cache);auto hook=Napi::Object::New(env);InitImTextHookAddon(env,hook);exports.Set("hook",hook);auto uia=Napi::Object::New(env);InitImTextUiaAddon(env,uia);exports.Set("uia",uia);return exports;}
