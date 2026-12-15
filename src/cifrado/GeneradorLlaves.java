package cifrado;

import java.security.SecureRandom;

/**
 * Generación de llaves y vectores de inicialización.
 *
 * Se usa SecureRandom (generador aleatorio criptográficamente seguro),
 * NO java.util.Random, porque Random es predecible: conociendo algunos
 * valores se pueden adivinar los siguientes.
 */
public final class GeneradorLlaves {

    private static final SecureRandom RND = new SecureRandom();

    private GeneradorLlaves() {}

    public static SecureRandom aleatorio() {
        return RND;
    }

    /** n bytes aleatorios (para llaves AES e IVs). */
    public static byte[] bytesAleatorios(int n) {
        byte[] b = new byte[n];
        RND.nextBytes(b);
        return b;
    }

    /** Llave AES de 128, 192 o 256 bits. */
    public static byte[] llaveAES(int bits) {
        if (bits != 128 && bits != 192 && bits != 256) {
            throw new IllegalArgumentException("AES solo admite llaves de 128, 192 o 256 bits.");
        }
        return bytesAleatorios(bits / 8);
    }

    /**
     * Llave DES de 8 bytes con paridad impar en cada byte (como indica el
     * estándar) y que no sea una de las llaves débiles.
     */
    public static byte[] llaveDES() {
        while (true) {
            byte[] k = bytesAleatorios(8);
            for (int i = 0; i < 8; i++) {
                int b = k[i] & 0xFE;
                if (Integer.bitCount(b) % 2 == 0) b |= 1; // ajustar paridad impar
                k[i] = (byte) b;
            }
            if (!CifradorDES.esLlaveDebil(k)) return k;
        }
    }

    /**
     * Matriz de Hill n x n aleatoria e invertible módulo 256
     * (se repite hasta que el determinante sea impar).
     */
    public static int[][] matrizHill(int n) {
        while (true) {
            int[][] m = new int[n][n];
            for (int i = 0; i < n; i++)
                for (int j = 0; j < n; j++)
                    m[i][j] = RND.nextInt(256);
            if (CifradorHill.determinante(m).testBit(0)) return m; // impar -> invertible
        }
    }

    /** Par de llaves RSA de 'bits' bits. */
    public static CifradorRSA.Llaves llavesRSA(int bits) {
        return CifradorRSA.generar(bits, RND);
    }
}
