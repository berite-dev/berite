// Test cases for berite.java.path-traversal (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.io.*;
import java.nio.file.*;
import javax.servlet.http.*;
import javax.ws.rs.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class FileController {
    private final Path base = Paths.get("/srv/files");

    @GetMapping("/download")
    public byte[] download(@RequestParam("name") String name) throws IOException {
        // ruleid: berite.java.path-traversal
        return Files.readAllBytes(Paths.get("/srv/files/" + name));
    }

    @GetMapping("/view")
    public byte[] view(@RequestParam String name) throws IOException {
        Path p = base.resolve(name);
        // ruleid: berite.java.path-traversal
        Files.newInputStream(p).close();
        Path safe = base.resolve(Paths.get(name).getFileName().toString());
        // ok: berite.java.path-traversal
        return Files.readAllBytes(safe);
    }

    @PostMapping("/upload")
    public void upload(@RequestParam("file") MultipartFile file) throws IOException {
        File dest = new File("/srv/uploads", file.getOriginalFilename());
        // ruleid: berite.java.path-traversal
        file.transferTo(dest);
        File named = new File("/srv/uploads", FilenameUtils.getName(file.getOriginalFilename()));
        // ok: berite.java.path-traversal
        file.transferTo(named);
        // ruleid: berite.java.path-traversal
        new File("/srv/uploads/" + file.getOriginalFilename()).delete();
    }

    @GetMapping("/checked")
    public byte[] checked(@RequestParam String name) throws IOException {
        Path p = base.resolve(name).normalize();
        if (p.startsWith(base)) {
            // ok: berite.java.path-traversal
            return Files.readAllBytes(p);
        }
        // ok: berite.java.path-traversal
        return Files.readAllBytes(Paths.get("/srv/files/default.txt"));
    }

    @PostMapping("/copy")
    public void copy(@RequestParam String name, @RequestParam String other) throws IOException {
        Jenkins.checkGoodName(name);
        // ok: berite.java.path-traversal
        Files.copy(template, base.resolve(name));
        Objects.requireNonNull(other);
        // ruleid: berite.java.path-traversal
        Files.copy(template, base.resolve(other));
        Item src = items.getItem(other);
        // ok: berite.java.path-traversal
        Files.copy(src.getConfigFile(), base.resolve("copy.xml"));
    }
}

class Logs extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        // ruleid: berite.java.path-traversal
        FileInputStream in = new FileInputStream("/var/log/app/" + request.getParameter("f"));
        // ok: berite.java.path-traversal
        FileInputStream fixed = new FileInputStream("/var/log/app/app.log");
    }
}

@Path("/docs")
class DocsResource {
    @DELETE
    public void remove(@PathParam("doc") String doc) throws IOException {
        // ruleid: berite.java.path-traversal
        Files.delete(Path.of("/data", doc));
    }
}
