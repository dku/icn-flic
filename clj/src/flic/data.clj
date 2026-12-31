(ns flic.data
  "NDN Data packets for FLIC: exact wire encoding (byte-identical with
  ndn-cxx and NDNd), DigestSha256 signing, and parsing."
  (:require [icn-clj.tlv :as tlv]
            [flic.tlv :as ft]
            [flic.name :as name])
  (:import [java.security MessageDigest]))

(def data-type 6)
(def meta-info 20)
(def content 21)
(def sig-info 22)
(def sig-value 23)
(def meta-content-type 24)
(def sig-type 27)

(def content-type-blob 0)
(def content-type-flic 1024)
(def digest-size 32)

(defn sha256
  "SHA-256 of a byte array."
  ^bytes [^bytes b]
  (let [md (MessageDigest/getInstance "SHA-256")]
    (.digest md b)))

(defn sha256-of
  "SHA-256 of the concatenation of byte arrays (nil elements skipped)."
  ^bytes [& arrays]
  (sha256 (apply tlv/cat-bytes arrays)))

(defn digest-signer
  "A build-data style signer: receives Name..Content, appends the
  DigestSha256 SignatureInfo, and signs the whole signed portion."
  [base]
  (let [sig-info-b (tlv/tlv sig-info (tlv/tlv sig-type (tlv/nni 0)))
        digest (sha256 (tlv/cat-bytes base sig-info-b))]
    {:sig-info sig-info-b
     :sig-value (tlv/tlv sig-value digest)}))

(defn make-data
  "Build a Data packet from [type value] name components, content bytes, and
  a content type.  MetaInfo is always present: empty for Blob, otherwise the
  ContentType field, matching the ndn-cxx and NDNd encodings used by the
  C++/Go implementations.  Signed with DigestSha256."
  ^bytes [components ^bytes content-b content-type]
  (let [meta (tlv/tlv meta-info
                      (if (zero? content-type)
                        (byte-array 0)
                        (tlv/tlv meta-content-type (tlv/nni content-type))))
        base (tlv/cat-bytes (name/encode components)
                            meta
                            (tlv/tlv content content-b))
        {:keys [sig-info sig-value]} (digest-signer base)]
    (tlv/tlv data-type (tlv/cat-bytes base sig-info sig-value))))

(defn implicit-digest
  "The NDN implicit digest: SHA-256 over the complete Data packet."
  [^bytes wire]
  (sha256 wire))

(defn parse-data
  "Parse a Data packet into {:name [[type value]..] :content-type n :content
  bytes}.  Returns nil when the packet is not a Data packet."
  [^bytes wire]
  (when (and (bytes? wire) (pos? (alength wire)))
    (let [{:keys [type value]} (tlv/read-tlv wire 0)]
      (when (= type data-type)
        (reduce
         (fn [acc {:keys [type value]}]
           (case type
             7 (assoc acc :name (name/parse value))
             20 (assoc acc :content-type
                       (reduce (fn [m {:keys [type value]}]
                                 (case type
                                   24 (ft/bytes->int value)
                                   m))
                               content-type-blob
                               (tlv/walk value)))
             21 (assoc acc :content value)
             acc))
         {:content-type content-type-blob}
         (tlv/walk value))))))

(defn manifest?
  "True when the Data packet carries a FLIC manifest."
  [{:keys [content-type]}]
  (= content-type content-type-flic))
