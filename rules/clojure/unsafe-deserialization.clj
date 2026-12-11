(ns app.import
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io])
  (:import [java.io ObjectInputStream]))

(defn import-handler [request]
  ;; ruleid: berite.clojure.unsafe-deserialization
  (let [in (ObjectInputStream. (:body request))]
    (.readObject in)))

(defn import-2 [request]
  (let [body (:body request)]
    ;; ruleid: berite.clojure.unsafe-deserialization
    (.readObject (java.io.ObjectInputStream. (io/input-stream body)))))

(defn import-edn [request]
  ;; ok: berite.clojure.unsafe-deserialization
  (edn/read-string (slurp (:body request))))

(defn load-cache [file]
  ;; ok: berite.clojure.unsafe-deserialization
  (.readObject (ObjectInputStream. (io/input-stream file))))
