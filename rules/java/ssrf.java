// Test cases for berite.java.ssrf (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.net.*;
import java.net.http.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.reactive.function.client.WebClient;

@RestController
public class PreviewController {
    private final RestTemplate restTemplate = new RestTemplate();
    private final WebClient webClient = WebClient.create();

    @GetMapping("/preview")
    public String preview(@RequestParam String url) throws Exception {
        // ruleid: berite.java.ssrf
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        // ruleid: berite.java.ssrf
        String body = restTemplate.getForObject(url, String.class);
        // ruleid: berite.java.ssrf
        webClient.get().uri(url).retrieve().bodyToMono(String.class).block();
        // ruleid: berite.java.ssrf
        HttpRequest r = HttpRequest.newBuilder(URI.create(url)).build();
        // ok: berite.java.ssrf
        restTemplate.getForObject("https://api.example.com/users/" + url, String.class);
        // ok: berite.java.ssrf
        restTemplate.getForObject("https://api.example.com/search?q=" + URLEncoder.encode(url, "UTF-8"), String.class);
        // ok: berite.java.ssrf
        webClient.get().uri("https://api.example.com/items/{id}", url).retrieve();
        return body;
    }

    @PostMapping("/hook")
    public void hook(@RequestBody Hook hook) throws Exception {
        // ruleid: berite.java.ssrf
        restTemplate.postForEntity(hook.getCallback(), hook, String.class);
        // ruleid: berite.java.ssrf
        Jsoup.connect("http://" + hook.getHost() + "/status").get();
    }
}

class Fetch extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        // ruleid: berite.java.ssrf
        CloseableHttpResponse r = client.execute(new HttpGet(req.getParameter("target")));
        // ok: berite.java.ssrf
        new URL("https://status.example.com/ping").openStream();
    }
}
