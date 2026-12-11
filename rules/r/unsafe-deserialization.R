#* @post /model
#* @parser octet
function(req) {
  # ruleid: berite.r.unsafe-deserialization
  model <- unserialize(req$bodyRaw)
  path <- file.path("uploads", req$args$name)
  # ruleid: berite.r.unsafe-deserialization
  m2 <- readRDS(path)
  # ok: berite.r.unsafe-deserialization
  data <- jsonlite::fromJSON(req$postBody)
  "ok"
}

load_model <- function() {
  # ok: berite.r.unsafe-deserialization
  readRDS("models/fit.rds")
}
