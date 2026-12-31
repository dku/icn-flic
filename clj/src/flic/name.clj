(ns flic.name
  "NDN names with typed components, encoded as [type value] pairs.  The FLIC
  wire needs typed components (segment 0x32, implicit digest 0x01) which the
  generic string model of icn-clj.name cannot express, so FLIC keeps its own
  representation while reusing icn-clj.tlv for the byte work."
  (:require [icn-clj.tlv :as tlv]
            [clojure.string :as str]
            [flic.tlv :as ft]))

(def generic 0x08)
(def segment-type 0x32)
(def implicit-digest-type 0x01)

(defn component "A component [type value]." [type value] [type value])
(defn gen "A generic (string) component." [s] [generic (tlv/utf8 (str s))])

(defn from-uri
  "Parse /a/b/c into a vector of generic components."
  [uri]
  (if (or (nil? uri) (= "" (str uri)) (= "/" (str uri)))
    []
    (mapv gen (->> (clojure.string/split (str uri) #"/")
                   (remove empty?)))))

(defn seg "A segment component with a FLIC INTEGER value." [n]
  [segment-type (ft/int->bytes n)])

(defn digest-comp "An implicit digest component." [^bytes digest]
  [implicit-digest-type digest])

(defn from-ndn-uri
  "Parse a URI as rendered by ndn-cxx/NDNd, supporting seg=N and
  sha256digest=HEX components."
  [uri]
  (if (or (nil? uri) (= "" (str uri)) (= "/" (str uri)))
    []
    (mapv (fn [c]
            (cond
              (str/starts-with? c "seg=") (seg (Long/parseLong (subs c 4)))
              (str/starts-with? c "sha256digest=") (digest-comp (tlv/hex->bytes (subs c 13)))
              :else (gen c)))
          (->> (clojure.string/split (str uri) #"/")
               (remove empty?)))))

(defn append
  "Append components to a name."
  [components & more]
  (into (vec components) more))

(defn components-bytes
  "The concatenated component TLVs of a name, without the Name TLV wrapper."
  ^bytes [components]
  (apply tlv/cat-bytes
         (map (fn [[type ^bytes value]] (tlv/tlv type value))
              components)))

(defn encode
  "Encode a Name TLV from [type value] components."
  ^bytes [components]
  (tlv/tlv ft/name-tlv (components-bytes components)))

(defn parse
  "Parse a Name TLV value into a vector of [type value] components."
  [^bytes name-value]
  (mapv (fn [{:keys [type value]}] [type value]) (tlv/walk name-value)))

(defn- type-str
  "Render a component type the way ndn-cxx prints it."
  [type]
  (condp = type
    generic ""
    segment-type "seg"
    implicit-digest-type "sha256digest"
    (format "0x%02x" type)))

(defn to-uri
  "Render components as /a/b/seg=9/sha256digest=... (matching ndn-cxx and
  NDNd URI rendering for the component types FLIC uses)."
  [components]
  (->> components
       (map (fn [[type ^bytes value]]
              (condp = type
                generic (tlv/utf8-str value)
                segment-type (str "seg=" (ft/bytes->int value))
                implicit-digest-type (str "sha256digest=" (tlv/bytes->hex value))
                (str (format "0x%02x" type) "=" (tlv/bytes->hex value)))))
       (cons "")
       (clojure.string/join "/")))
