import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class StatementController {
    private final Importer importer = new Importer();

    @PostMapping("/statements")
    public String upload(@RequestParam("file") MultipartFile file) throws Exception {
        importer.importStatement(file.getInputStream());
        return "ok";
    }
}
