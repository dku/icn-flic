(ns flic.tlv
  "NDN-FLIC/1 TLV profile plus the FLIC INTEGER encoding.  The manifest TLV
  types live in 0x100-0x142 because NDN TLV type 0 is not encodable and
  draft-irtf-icnrg-flic-07 only registers CCNx-relative values.  FLIC
  INTEGERs are minimal big-endian unsigned integers of 1-8 octets (NOT the
  NDN NNI's 1/2/4/8 form)."
  (:require [icn-clj.tlv :as tlv]))

;; --- manifest payload context --------------------------------------------
(def security-ctx   0x100)
(def node           0x101)
(def encrypted-node 0x102)
(def auth-tag       0x103)

;; --- SecurityCtx context --------------------------------------------------
(def aead-ctx       0x104)
(def rsa-oaep-ctx   0x105)
(def key-num        0x106)
(def nonce          0x107)
(def aead-mode      0x108)
(def kdf-data       0x109)
(def kdf-alg        0x10A)
(def kdf-info       0x10B)
(def hash-alg       0x10C)
(def wrapped-key    0x10D)
(def key-id         0x10E)

;; --- Node / NodeData context ----------------------------------------------
(def node-data      0x110)
(def hash-group     0x111)
(def subtree-size   0x112)
(def subtree-digest 0x113)
(def nc-def         0x114)
(def nc-id          0x115)
(def locators       0x116)
(def ptrs           0x117)
(def annotated-ptrs 0x118)
(def ptr-block      0x119)
(def ptr            0x11A)
(def group-data     0x11B)
(def pad            0x11C)

;; --- name constructor schemas ----------------------------------------------
(def hash-schema      0x120)
(def prefix-schema    0x121)
(def segmented-schema 0x122)
(def suffix-type      0x123)
(def protocol-flags   0x124)
(def link             0x125)

;; --- GroupData context ------------------------------------------------------
(def leaf-size       0x130)
(def leaf-digest     0x131)
(def start-segment-id 0x132)

;; --- annotations and vendor extensions --------------------------------------
(def size-annotation      0x140)
(def segment-id-annotation 0x141)
(def vendor               0x142)

;; NDN name/component types used as values
(def hash-value 0x01)
(def name-tlv   0x07)

;; ---------------------------------------------------------------------------
;; FLIC INTEGER: minimal big-endian 1-8 octets
;; ---------------------------------------------------------------------------

(defn int->bytes
  "Encode n as a FLIC INTEGER (minimal big-endian, 1 to 8 octets)."
  ^bytes [n]
  (let [n (long n)]
    (when (neg? n) (throw (IllegalArgumentException. "negative FLIC INTEGER")))
    (let [len (loop [len 1]
                (if (and (< len 8) (not (zero? (bit-shift-right n (* 8 len)))))
                  (recur (inc len))
                  len))
          out (byte-array len)]
      (dotimes [i len]
        (aset out (- len 1 i)
              (unchecked-byte (bit-and (bit-shift-right n (* 8 i)) 0xff))))
      out)))

(defn bytes->int
  "Decode a FLIC INTEGER of 1-8 octets."
  [^bytes b]
  (when-not (<= 1 (alength b) 8)
    (throw (IllegalArgumentException. (str "FLIC INTEGER must be 1-8 octets, got " (alength b)))))
  (reduce (fn [acc x] (bit-or (bit-shift-left acc 8) (bit-and x 0xff)))
          0 b))

(defn block
  "A TLV block: type plus value bytes."
  ^bytes [type ^bytes value]
  (tlv/tlv type value))

(defn block-int
  "A TLV block whose value is a FLIC INTEGER."
  ^bytes [type n]
  (tlv/tlv type (int->bytes n)))

(defn block-empty
  "A TLV block with an empty value."
  ^bytes [type]
  (tlv/tlv type (byte-array 0)))

(defn digest-block
  "A TLV block whose value is a 32-byte digest."
  ^bytes [type ^bytes digest]
  (tlv/tlv type digest))
