import java.io.*;

class Loader {
    Object load(InputStream body) throws Exception {
        ObjectInputStream in = new ObjectInputStream(body);
        // ruleid: java-unsafe-deserialization
        return in.readObject();
    }

    Object filtered(InputStream body) throws Exception {
        ObjectInputStream in = new ObjectInputStream(body);
        in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.*;!*"));
        // ok: java-unsafe-deserialization
        return in.readObject();
    }
}
