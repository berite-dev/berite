library(DBI)

#* @get /users
function(req) {
  name <- req$argsQuery$name
  # ruleid: berite.r.sql-injection
  dbGetQuery(con, paste0("SELECT * FROM users WHERE name = '", name, "'"))
  sql <- sprintf("DELETE FROM users WHERE name = '%s'", name)
  # ruleid: berite.r.sql-injection
  DBI::dbExecute(con, sql)
  # ruleid: berite.r.sql-injection
  RODBC::sqlQuery(ch, paste("SELECT * FROM users ORDER BY", req$args$order))
  # ok: berite.r.sql-injection
  dbGetQuery(con, "SELECT * FROM users WHERE name = ?", params = list(name))
  # ok: berite.r.sql-injection
  dbGetQuery(con, paste0("SELECT * FROM users WHERE name = ", dbQuoteString(con, name)))
  # ok: berite.r.sql-injection
  dbExecute(con, sprintf("DELETE FROM users WHERE id = %d", as.integer(req$args$id)))
}

server <- function(input, output, session) {
  output$table <- renderTable({
    # ruleid: berite.r.sql-injection
    dbGetQuery(con, paste("SELECT * FROM sales WHERE region =", input$region))
  })
}

count_rows <- function(con, table) {
  # ok: berite.r.sql-injection
  dbGetQuery(con, paste("SELECT count(*) FROM", table))
}
