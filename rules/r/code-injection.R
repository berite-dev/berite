#* @get /calc
function(req) {
  expr <- req$argsQuery$expr
  # ruleid: berite.r.code-injection
  result <- eval(parse(text = expr))
  # ruleid: berite.r.code-injection
  eval(str2lang(req$args$formula))
  # ok: berite.r.code-injection
  n <- as.numeric(expr)
  # ok: berite.r.code-injection
  eval(parse(text = "1 + 2"))
  result
}

server <- function(input, output, session) {
  output$value <- renderPrint({
    # ruleid: berite.r.code-injection
    eval(rlang::parse_expr(input$expression))
  })
}

load_plugin <- function(path) {
  # ok: berite.r.code-injection
  source(path)
}
