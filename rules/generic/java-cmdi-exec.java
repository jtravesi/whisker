class Ping {
    void run(String host) throws Exception {
        // ruleid: java-cmdi-exec
        Runtime.getRuntime().exec("ping -c 1 " + host);
        // ruleid: java-cmdi-exec
        new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start();
        // ok: java-cmdi-exec
        Runtime.getRuntime().exec("uptime");
        // ok: java-cmdi-exec
        new ProcessBuilder("ping", "-c", "1", host).start();
        // ok: java-cmdi-exec
        new ProcessBuilder("sh", "-c", "uptime").start();
    }
}
