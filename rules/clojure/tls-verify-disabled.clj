(ns app.client
  (:require [clj-http.client :as client]
            [org.httpkit.client :as http])
  (:import [org.apache.http.conn.ssl NoopHostnameVerifier]))

(defn fetch [url]
  ;; ruleid: berite.clojure.tls-verify-disabled
  (client/get url {:as :json :insecure? true :throw-exceptions false}))

(defn fetch-2 [url]
  ;; ruleid: berite.clojure.tls-verify-disabled
  @(http/get url {:insecure? true}))

(defn builder [b]
  ;; ruleid: berite.clojure.tls-verify-disabled
  (.setSSLHostnameVerifier b NoopHostnameVerifier/INSTANCE))

(defn fetch-ok [url]
  ;; ok: berite.clojure.tls-verify-disabled
  (client/get url {:as :json :insecure? false}))

(defn fetch-ok-2 [url store]
  ;; ok: berite.clojure.tls-verify-disabled
  (client/get url {:trust-store store :trust-store-pass "changeit"}))
