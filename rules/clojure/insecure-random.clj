(ns app.tokens
  (:require [buddy.core.nonce :as nonce]
            [buddy.core.codecs :as codecs]))

;; ruleid: berite.clojure.insecure-random
(def api-key (str (rand-int 100000000)))

(defn make-reset [user]
  ;; ruleid: berite.clojure.insecure-random
  (let [reset-code (apply str (repeatedly 6 #(rand-int 10)))]
    (assoc user :reset reset-code)))

(defn new-session-token []
  ;; ruleid: berite.clojure.insecure-random
  (apply str (repeatedly 32 #(rand-nth "abcdef0123456789"))))

(defn gen-csrf []
  ;; ruleid: berite.clojure.insecure-random
  (.nextLong (java.util.Random.)))

(defn new-session-token-2 []
  ;; ok: berite.clojure.insecure-random
  (codecs/bytes->hex (nonce/random-bytes 32)))

;; ok: berite.clojure.insecure-random
(def retry-jitter (rand-int 500))

(defn pick-server [servers]
  ;; ok: berite.clojure.insecure-random
  (rand-nth servers))
