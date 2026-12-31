(ns flic.store
  "On-disk store directories, byte-compatible with the C++ and Go tools:
  root.data, objects/<hex-sha256>.data, and store.json."
  (:require [icn-clj.tlv :as tlv]
            [flic.data :as data]
            [flic.name :as name]
            [clojure.string :as str])
  (:import [java.io File]
           [java.nio.file Files Paths]))

(defn- json-escape
  [s]
  (-> s (str/replace "\\" "\\\\") (str/replace "\"" "\\\"")))

(defn store-json
  "store.json bytes, identical to the Go json.MarshalIndent output used by
  the other implementations."
  ^String [{:keys [root-name-uri root-digest-hex data-size chunk-size naming
                   data-prefix-uri manifest-prefix-uri locators data-count
                   manifest-count encrypted key-num aead-mode]}]
  (str "{\n"
       "  \"version\": 1,\n"
       "  \"profile\": \"ndn-flic/1\",\n"
       "  \"rootName\": \"" (json-escape root-name-uri) "\",\n"
       "  \"rootDigest\": \"" root-digest-hex "\",\n"
       "  \"dataSize\": " data-size ",\n"
       "  \"chunkSize\": " chunk-size ",\n"
       "  \"naming\": \"" naming "\",\n"
       "  \"dataPrefix\": \"" (json-escape data-prefix-uri) "\",\n"
       "  \"manifestPrefix\": \"" (json-escape manifest-prefix-uri) "\",\n"
       (when (seq locators)
         (str "  \"locators\": [\n"
              (str/join ",\n" (map #(str "    \"" (json-escape %) "\"") locators))
              "\n  ],\n"))
       "  \"dataCount\": " data-count ",\n"
       "  \"manifestCount\": " manifest-count
       (when encrypted
         (str ",\n  \"encrypted\": true,\n"
              "  \"keyNum\": " key-num ",\n"
              "  \"aeadMode\": " aead-mode))
       "\n}"))

(defn save-store!
  "Write a collection to a store directory."
  [dir {:keys [root objects root-name root-digest data-size data-count
               manifest-count]} opts]
  (let [dir (File. (str dir))
        objects-dir (File. dir "objects")]
    (.mkdirs objects-dir)
    (doseq [^bytes wire objects]
      (let [digest (data/implicit-digest wire)
            f (File. objects-dir (str (tlv/bytes->hex digest) ".data"))]
        (when-not (.exists f)
          (Files/write (.toPath f) wire (make-array java.nio.file.OpenOption 0)))))
    (Files/write (.toPath (File. dir "root.data")) ^bytes root
                 (make-array java.nio.file.OpenOption 0))
    (Files/write (.toPath (File. dir "store.json"))
                 (.getBytes (store-json
                             {:root-name-uri (name/to-uri root-name)
                              :root-digest-hex (tlv/bytes->hex root-digest)
                              :data-size data-size
                              :chunk-size (or (:chunk-size opts) 0)
                              :naming (name (:naming opts))
                              :data-prefix-uri (name/to-uri (:data-prefix opts))
                              :manifest-prefix-uri (name/to-uri (:manifest-prefix opts))
                              :locators (mapv name/to-uri (:locators opts))
                              :data-count data-count
                              :manifest-count manifest-count
                              :encrypted (boolean (:encryption opts))
                              :key-num (get-in opts [:encryption :key-num])
                              :aead-mode (get-in opts [:encryption :mode])})
                     "UTF-8")
                 (make-array java.nio.file.OpenOption 0))))

(defn load-store
  "Read a store directory.  Returns {:root wire :store {key-hex wire}
  :meta {...}}.  The store map is keyed by full-name bytes hex and by
  digest hex."
  [dir]
  (let [dir (File. (str dir))
        root (Files/readAllBytes (.toPath (File. dir "root.data")))
        add-object (fn [store ^bytes wire]
                     (let [d (data/parse-data wire)
                           digest (data/implicit-digest wire)
                           full-name (name/encode (name/append (:name d)
                                                               (name/digest-comp digest)))]
                       (-> store
                           (assoc (tlv/bytes->hex full-name) wire)
                           (assoc (tlv/bytes->hex digest) wire))))
        objects-dir (File. dir "objects")
        store (reduce add-object {} (for [^File f (.listFiles objects-dir)
                                          :when (.isFile f)
                                          :when (.endsWith (.getName f) ".data")]
                                      (Files/readAllBytes (.toPath f))))
        root-data (data/parse-data root)
        store (assoc store (tlv/bytes->hex (name/encode (:name root-data))) root)]
    {:root root
     :store store}))

(defn store-fetcher
  "A consumer fetcher backed by a loaded store map."
  [store]
  (fn [name-comps]
    (or (get store (tlv/bytes->hex (name/encode name-comps)))
        (let [last (peek name-comps)]
          (when (and last (= name/implicit-digest-type (first last)))
            (get store (tlv/bytes->hex (nth last 1))))))))
