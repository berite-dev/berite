library(plumber)

#* @post /convert
function(req, res) {
  file <- req$args$file
  # ruleid: berite.r.command-injection
  system(paste("convert", file, "out.png"))
  # ruleid: berite.r.command-injection
  out <- system2("convert", c(file, "out.png"), stdout = TRUE)
  # ruleid: berite.r.command-injection
  con <- pipe(paste0("tar czf - ", req$argsQuery$dir))
  # ruleid: berite.r.command-injection
  system(paste("ping -c 1", req$HTTP_X_HOST))
  # ruleid: berite.r.command-injection
  system(paste("ls", req[["argsQuery"]]$dir))
  # ok: berite.r.command-injection
  system(paste("convert", shQuote(file), "out.png"))
  # ok: berite.r.command-injection
  processx::run("convert", c(file, "out.png"))
  # ok: berite.r.command-injection
  system("convert in.png out.png")
  "ok"
}

server <- function(input, output, session) {
  observeEvent(input$run, {
    # ruleid: berite.r.command-injection
    output$log <- renderText(system(paste("ping -c 1", input$host), intern = TRUE))
  })
}

run_tool <- function(settings) {
  # ok: berite.r.command-injection
  system(settings$command)
}
