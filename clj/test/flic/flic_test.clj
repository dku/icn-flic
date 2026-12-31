(ns flic.flic-test
  "Unit tests for the Clojure FLIC implementation."
  (:require [clojure.test :refer [deftest is testing]]
            [clojure.string :as str]
            [icn-clj.tlv :as tlv]
            [icn-clj.lp :as lp]
            [flic.name :as name]
            [flic.data :as data]
            [flic.codec :as codec]
            [flic.crypto :as crypto]
            [flic.builder :as builder]
            [flic.consumer :as consumer]
            [flic.net :as net]
            [flic.store :as store])
  (:import [java.util Arrays]))

(defn- test-data
  ^bytes [size seed]
  (let [out (byte-array size)
        state (long-array [seed])]
    (dotimes [i size]
      (aset state 0 (bit-and (+ (* (aget state 0) 1664525) 1013904223) 0xFFFFFFFF))
      (aset out i (unchecked-byte (bit-shift-right (aget state 0) 24))))
    out))

(defn- add-wire
  [store ^bytes wire]
  (let [d (data/parse-data wire)
        digest (data/implicit-digest wire)
        full-name (name/encode (name/append (:name d) (name/digest-comp digest)))]
    (-> store
        (assoc (tlv/bytes->hex full-name) wire)
        (assoc (tlv/bytes->hex digest) wire))))

(defn- comps-hex
  [comps]
  (mapv (fn [[t v]] [t (tlv/bytes->hex v)]) comps))

(defn- collection-store
  [{:keys [objects]}]
  (reduce add-wire {} objects))

(deftest codec-round-trip
  (let [d (byte-array 32)
        h (byte-array 32)]
    (Arrays/fill d (unchecked-byte 0xCD))
    (Arrays/fill h (unchecked-byte 0x01))
    (let [manifest
          {:node
           {:data {:subtree-size 1234
                   :subtree-digest d
                   :locators [(name/from-uri "/hint/one")]
                   :nc-defs [{:nc-id 7 :schema :segmented
                              :prefix (name/from-uri "/test/prefix")
                              :suffix-type 0x32
                              :locators [(name/from-uri "/hint/two")]}]}
            :groups [{:data {:nc-id 7 :start-segment-id 42
                             :leaf-size 100 :leaf-digest d :locators []}
                      :pointers [{:hash h :size 100 :segment-id 42
                                  :link (name/from-uri "/test/link")}]}]}}
          decoded (codec/decode-manifest (codec/encode-manifest manifest))]
      (is (= 1234 (get-in decoded [:node :data :subtree-size])))
      (is (= 1 (count (get-in decoded [:node :data :nc-defs]))))
      (is (= :segmented (get-in decoded [:node :data :nc-defs 0 :schema])))
      (is (= (comps-hex (name/from-uri "/test/prefix"))
             (comps-hex (get-in decoded [:node :data :nc-defs 0 :prefix]))))
      (is (= 1 (count (get-in decoded [:node :groups]))))
      (is (= 42 (get-in decoded [:node :groups 0 :data :start-segment-id])))
      (is (= 1 (count (get-in decoded [:node :groups 0 :pointers]))))
      (is (= 100 (get-in decoded [:node :groups 0 :pointers 0 :size])))
      (is (= 42 (get-in decoded [:node :groups 0 :pointers 0 :segment-id])))
      (is (= (comps-hex (name/from-uri "/test/link"))
             (comps-hex (get-in decoded [:node :groups 0 :pointers 0 :link]))))
      (is (Arrays/equals h (get-in decoded [:node :groups 0 :pointers 0 :hash]))))))

(defn- fetch-all
  [coll opts]
  (consumer/fetch-collection (:root coll)
                             (store/store-fetcher (collection-store coll))
                             opts))

(deftest build-fetch-round-trip
  (let [input (test-data 100000 0x12345678)
        opts {:chunk-size 1000 :data-ptrs-per-manifest 8 :manifest-ptrs-per-manifest 4
              :data-prefix (name/from-uri "/test/data")
              :manifest-prefix (name/from-uri "/test/mfst")
              :locators [(name/from-uri "/locator/a") (name/from-uri "/locator/b")]}
        coll (builder/build-collection input opts)
        {:keys [content stats]} (fetch-all coll {})]
    (is (= 100 (:data-count coll)))
    (is (< 1 (:manifest-count coll)))
    (is (str/starts-with? (name/to-uri (:root-name coll)) "/test/mfst/seg="))
    (is (Arrays/equals input content))
    (is (= (alength input) (:bytes stats)))
    (is (pos? (:objects stats)))))

(deftest prefix-naming
  (let [input (test-data 10000 42)
        opts {:naming :prefix :chunk-size 512 :data-ptrs-per-manifest 4
              :manifest-ptrs-per-manifest 4
              :data-prefix (name/from-uri "/test/prefix/data")
              :manifest-prefix (name/from-uri "/test/prefix/mfst")}
        coll (builder/build-collection input opts)
        {:keys [content]} (fetch-all coll {})]
    (is (Arrays/equals input content))))

(deftest empty-input
  (let [input (byte-array 0)
        opts {:data-prefix (name/from-uri "/e/d") :manifest-prefix (name/from-uri "/e/m")}
        coll (builder/build-collection input opts)
        {:keys [content]} (fetch-all coll {})]
    (is (Arrays/equals input content))))

(deftest no-metadata
  (let [input (test-data 20000 7)
        opts {:chunk-size 1000 :data-ptrs-per-manifest 4 :manifest-ptrs-per-manifest 4
              :include-sizes false :include-digests false
              :data-prefix (name/from-uri "/nm/d") :manifest-prefix (name/from-uri "/nm/m")}
        coll (builder/build-collection input opts)
        {:keys [content]} (fetch-all coll {:verify-sizes? false :verify-digests? false})]
    (is (Arrays/equals input content))))

(deftest encryption-round-trip
  (let [input (test-data 20000 0xABCD)
        key (byte-array (map unchecked-byte (range 32)))
        opts {:chunk-size 1000 :data-ptrs-per-manifest 4 :manifest-ptrs-per-manifest 4
              :data-prefix (name/from-uri "/enc/d") :manifest-prefix (name/from-uri "/enc/m")
              :encryption {:key-num 7 :key key :mode crypto/aes-256-gcm}}
        coll (builder/build-collection input opts)
        {:keys [content]} (fetch-all coll {:aead-keys {7 key}})]
    (is (Arrays/equals input content))
    (is (thrown? clojure.lang.ExceptionInfo
                 (fetch-all coll {:aead-keys {7 (byte-array 32)}})))))

(deftest digest-mismatch
  (let [input (test-data 4000 99)
        opts {:chunk-size 500 :data-ptrs-per-manifest 4 :manifest-ptrs-per-manifest 2
              :data-prefix (name/from-uri "/tamper/d") :manifest-prefix (name/from-uri "/tamper/m")}
        coll (builder/build-collection input opts)
        store (collection-store coll)
        target (first (for [w (:objects coll)
                            :let [d (data/parse-data w)]
                            :when (not (data/manifest? d))]
                        w))
        tampered (data/make-data (:name (data/parse-data target))
                                 (tlv/utf8 "tampered") data/content-type-blob)
        digest (data/implicit-digest target)
        full-name (name/encode (name/append (:name (data/parse-data target))
                                            (name/digest-comp digest)))
        store (-> store
                  (assoc (tlv/bytes->hex full-name) tampered)
                  (assoc (tlv/bytes->hex digest) tampered))]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"digest mismatch"
                          (consumer/fetch-collection (:root coll)
                                                     (store/store-fetcher store)
                                                     {})))))

(deftest invalid-fanout
  (let [input (test-data 1000 1)
        opts {:chunk-size 256 :data-ptrs-per-manifest 2 :manifest-ptrs-per-manifest 1
              :data-prefix (name/from-uri "/x/d") :manifest-prefix (name/from-uri "/x/m")}]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"at least 2"
                          (builder/build-collection input opts)))))

(deftest network-packets
  (testing "Interest encode/parse round trip with typed components"
    (let [comps (name/from-ndn-uri "/test/mfst/seg=9")
          interest (net/encode-interest comps)]
      (is (= (comps-hex comps) (comps-hex (net/parse-interest-name interest))))))
  (testing "store lookup answers bare and LP-wrapped Interests"
    (let [input (test-data 1000 5)
          opts {:chunk-size 250 :data-ptrs-per-manifest 2 :manifest-ptrs-per-manifest 2
                :data-prefix (name/from-uri "/n/d") :manifest-prefix (name/from-uri "/n/m")}
          coll (builder/build-collection input opts)
          store (collection-store coll)
          root-data (data/parse-data (:root coll))
          store (assoc store (tlv/bytes->hex (name/encode (:name root-data))) (:root coll))
          root-name (name/from-ndn-uri (name/to-uri (:root-name coll)))
          interest (net/encode-interest root-name)
          bare-reply (net/handle-packet store interest)
          lp-reply (net/handle-packet store (lp/wrap interest (byte-array 6)))]
      (is (some? bare-reply))
      (is (some? lp-reply))
      (is (nil? (net/handle-packet store (net/encode-interest
                                          (name/append root-name (name/gen "nope")))))))))
