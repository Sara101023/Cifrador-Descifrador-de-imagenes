package util;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Función hash SHA-256: convierte cualquier cantidad de datos en una
 * "huella" de 32 bytes (64 dígitos hex). Si cambia un solo bit de la
 * entrada, la huella cambia por completo. Por eso sirve para comprobar
 * que la imagen recuperada es idéntica a la original.
 */
public final class Hash {

    private Hash() {}

    public static byte[] sha256(byte[] datos) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(datos);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 no disponible", e);
        }
    }

    public static String sha256Hex(byte[] datos) {
        return Hex.aHex(sha256(datos));
    }
}
