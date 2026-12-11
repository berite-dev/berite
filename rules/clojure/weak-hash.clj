(ns app.auth
  (:require [buddy.core.hash :as hash]
            [buddy.core.codecs :as codecs]
            [buddy.hashers :as hashers]
            [digest])
  (:import [java.security MessageDigest]))

(defn store-user [user]
  ;; ruleid: berite.clojure.weak-hash
  (assoc user :hash (codecs/bytes->hex (hash/md5 (:password user)))))

(defn hash-password [pw]
  ;; ruleid: berite.clojure.weak-hash
  (let [md (MessageDigest/getInstance "SHA-1")]
    (.digest md (.getBytes pw))))

(defn check-pwd [user pwd]
  ;; ruleid: berite.clojure.weak-hash
  (= (:hash user) (digest/md5 pwd)))

(defn store-user-2 [user]
  ;; ok: berite.clojure.weak-hash
  (assoc user :hash (hashers/derive (:password user))))

(defn etag [body]
  ;; ok: berite.clojure.weak-hash
  (codecs/bytes->hex (hash/md5 body)))

(defn hash-password-2 [pw]
  ;; ok: berite.clojure.weak-hash
  (let [md (MessageDigest/getInstance "SHA-256")]
    (.digest md (.getBytes pw))))

(defn password-digest
  "Digest for the legacy table."
  [s]
  ;; ruleid: berite.clojure.weak-hash
  (digest/sha-1 s))
