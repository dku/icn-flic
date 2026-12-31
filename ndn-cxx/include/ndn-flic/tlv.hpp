// NDN-FLIC/1 TLV type assignments.
//
// draft-irtf-icnrg-flic-07 defines the manifest grammar but only registers
// CCNx TLV type values (context-relative, starting at 0x0000).  NDN TLV type 0
// is not encodable, so NDN needs its own assignment.  This is the profile used
// by this implementation; it is stable and documented in PROFILE.md.  The
// outer Manifest TLV is replaced by the NDN Data ContentType (1024), per
// Section 3.9.2 of the draft.
#pragma once

#include <cstdint>

namespace ndn::flic::tlv {

// Manifest payload context.
constexpr uint64_t SecurityCtx   = 0x100;
constexpr uint64_t Node          = 0x101;
constexpr uint64_t EncryptedNode = 0x102;
constexpr uint64_t AuthTag       = 0x103;

// SecurityCtx context.
constexpr uint64_t AeadCtx       = 0x104;
constexpr uint64_t RsaOaepCtx    = 0x105;
constexpr uint64_t KeyNum        = 0x106;
constexpr uint64_t Nonce         = 0x107;
constexpr uint64_t AeadMode      = 0x108;
constexpr uint64_t KdfData       = 0x109;
constexpr uint64_t KdfAlg        = 0x10A;
constexpr uint64_t KdfInfo       = 0x10B;
constexpr uint64_t HashAlg       = 0x10C;
constexpr uint64_t WrappedKey    = 0x10D;
constexpr uint64_t KeyId         = 0x10E;

// Node / NodeData context.
constexpr uint64_t NodeData      = 0x110;
constexpr uint64_t HashGroup     = 0x111;
constexpr uint64_t SubtreeSize   = 0x112;
constexpr uint64_t SubtreeDigest = 0x113;
constexpr uint64_t NcDef         = 0x114;
constexpr uint64_t NcId          = 0x115;
constexpr uint64_t Locators      = 0x116;
constexpr uint64_t Ptrs          = 0x117;
constexpr uint64_t AnnotatedPtrs = 0x118;
constexpr uint64_t PtrBlock      = 0x119;
constexpr uint64_t Ptr           = 0x11A;
constexpr uint64_t GroupData     = 0x11B;
constexpr uint64_t Pad           = 0x11C;

// Name constructor schema context.
constexpr uint64_t HashSchema      = 0x120;
constexpr uint64_t PrefixSchema    = 0x121;
constexpr uint64_t SegmentedSchema = 0x122;
constexpr uint64_t SuffixType      = 0x123;
constexpr uint64_t ProtocolFlags   = 0x124;
constexpr uint64_t Link            = 0x125;

// GroupData context.
constexpr uint64_t LeafSize       = 0x130;
constexpr uint64_t LeafDigest     = 0x131;
constexpr uint64_t StartSegmentId = 0x132;

// Pointer annotations and vendor extensions.
constexpr uint64_t SizeAnnotation      = 0x140;
constexpr uint64_t SegmentIdAnnotation = 0x141;
constexpr uint64_t Vendor              = 0x142;

// NDN name/component types used as values.
constexpr uint64_t HashValue = 0x01; ///< ImplicitSha256DigestComponent
constexpr uint64_t NameTlv   = 0x07;

} // namespace ndn::flic::tlv
