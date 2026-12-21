import javax.crypto.Cipher;

class Crypto {
    void init() throws Exception {
        // ruleid: java-weak-cipher
        Cipher a = Cipher.getInstance("DES/CBC/PKCS5Padding");
        // ruleid: java-weak-cipher
        Cipher b = Cipher.getInstance("AES/ECB/PKCS5Padding");
        // ruleid: java-weak-cipher
        Cipher c = Cipher.getInstance("AES");
        // ok: java-weak-cipher
        Cipher d = Cipher.getInstance("AES/GCM/NoPadding");
    }
}
