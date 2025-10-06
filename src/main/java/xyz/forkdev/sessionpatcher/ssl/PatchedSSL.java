package xyz.forkdev.sessionpatcher.ssl;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.security.KeyStore;

public class PatchedSSL {
    public static SSLContext sslContext;

    private static void init() {
        // Initialize patched keystore
        try {
            KeyStore myKeyStore = KeyStore.getInstance("JKS");
            myKeyStore.load(PatchedSSL.class.getResourceAsStream("/patched-keystore.jks"), "changeit".toCharArray());

            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(myKeyStore, null);

            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(myKeyStore);

            sslContext = SSLContext.getInstance("TLS");
            sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        } catch (Exception ignored) {}
    }

    static { init(); }
}