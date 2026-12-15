package cifrado;

/**
 * DES (Data Encryption Standard, FIPS 46-3) implementado desde cero.
 *
 *  - Bloque: 64 bits (8 bytes).
 *  - Llave: 64 bits (8 bytes), de los cuales solo 56 se usan; el último bit
 *    de cada byte es de paridad y se descarta en la permutación PC-1.
 *  - Estructura: red de Feistel de 16 rondas.
 *
 * Red de Feistel: el bloque se divide en mitad izquierda L y derecha R.
 * En cada ronda:   L_i = R_{i-1}
 *                  R_i = L_{i-1} XOR f(R_{i-1}, K_i)
 * Para descifrar se hace EXACTAMENTE lo mismo pero con las subllaves en
 * orden inverso (K16 ... K1). La función f no necesita ser invertible.
 *
 * En las tablas, los bits se numeran del 1 (el más significativo) en adelante,
 * igual que en el estándar.
 */
public class CifradorDES implements CifradorBloque {

    /** Permutación inicial IP. */
    private static final int[] IP = {
        58, 50, 42, 34, 26, 18, 10, 2,  60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6,  64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17,  9, 1,  59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5,  63, 55, 47, 39, 31, 23, 15, 7
    };

    /** Permutación final = inversa de IP (se calcula, no se copia). */
    private static final int[] FP = new int[64];
    static {
        for (int i = 0; i < 64; i++) FP[IP[i] - 1] = i + 1;
    }

    /** Expansión E: 32 bits -> 48 bits (algunos bits se repiten). */
    private static final int[] E = {
        32,  1,  2,  3,  4,  5,   4,  5,  6,  7,  8,  9,
         8,  9, 10, 11, 12, 13,  12, 13, 14, 15, 16, 17,
        16, 17, 18, 19, 20, 21,  20, 21, 22, 23, 24, 25,
        24, 25, 26, 27, 28, 29,  28, 29, 30, 31, 32,  1
    };

    /** Permutación P aplicada a la salida de las S-boxes. */
    private static final int[] P = {
        16,  7, 20, 21, 29, 12, 28, 17,   1, 15, 23, 26,  5, 18, 31, 10,
         2,  8, 24, 14, 32, 27,  3,  9,  19, 13, 30,  6, 22, 11,  4, 25
    };

    /** PC-1: de la llave de 64 bits elige 56 (quita los bits de paridad). */
    private static final int[] PC1 = {
        57, 49, 41, 33, 25, 17,  9,   1, 58, 50, 42, 34, 26, 18,
        10,  2, 59, 51, 43, 35, 27,  19, 11,  3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15,   7, 62, 54, 46, 38, 30, 22,
        14,  6, 61, 53, 45, 37, 29,  21, 13,  5, 28, 20, 12,  4
    };

    /** PC-2: de los 56 bits elige 48 para formar cada subllave. */
    private static final int[] PC2 = {
        14, 17, 11, 24,  1,  5,   3, 28, 15,  6, 21, 10,
        23, 19, 12,  4, 26,  8,  16,  7, 27, 20, 13,  2,
        41, 52, 31, 37, 47, 55,  30, 40, 51, 45, 33, 48,
        44, 49, 39, 56, 34, 53,  46, 42, 50, 36, 29, 32
    };

    /** Rotaciones a la izquierda de C y D en cada ronda. */
    private static final int[] ROTACIONES = {1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1};

    /** Las 8 cajas S: cada una convierte 6 bits en 4 (la parte NO lineal de DES). */
    private static final int[][] S = {
        { 14, 4,13, 1, 2,15,11, 8, 3,10, 6,12, 5, 9, 0, 7,   0,15, 7, 4,14, 2,13, 1,10, 6,12,11, 9, 5, 3, 8,
           4, 1,14, 8,13, 6, 2,11,15,12, 9, 7, 3,10, 5, 0,  15,12, 8, 2, 4, 9, 1, 7, 5,11, 3,14,10, 0, 6,13 },
        { 15, 1, 8,14, 6,11, 3, 4, 9, 7, 2,13,12, 0, 5,10,   3,13, 4, 7,15, 2, 8,14,12, 0, 1,10, 6, 9,11, 5,
           0,14, 7,11,10, 4,13, 1, 5, 8,12, 6, 9, 3, 2,15,  13, 8,10, 1, 3,15, 4, 2,11, 6, 7,12, 0, 5,14, 9 },
        { 10, 0, 9,14, 6, 3,15, 5, 1,13,12, 7,11, 4, 2, 8,  13, 7, 0, 9, 3, 4, 6,10, 2, 8, 5,14,12,11,15, 1,
          13, 6, 4, 9, 8,15, 3, 0,11, 1, 2,12, 5,10,14, 7,   1,10,13, 0, 6, 9, 8, 7, 4,15,14, 3,11, 5, 2,12 },
        {  7,13,14, 3, 0, 6, 9,10, 1, 2, 8, 5,11,12, 4,15,  13, 8,11, 5, 6,15, 0, 3, 4, 7, 2,12, 1,10,14, 9,
          10, 6, 9, 0,12,11, 7,13,15, 1, 3,14, 5, 2, 8, 4,   3,15, 0, 6,10, 1,13, 8, 9, 4, 5,11,12, 7, 2,14 },
        {  2,12, 4, 1, 7,10,11, 6, 8, 5, 3,15,13, 0,14, 9,  14,11, 2,12, 4, 7,13, 1, 5, 0,15,10, 3, 9, 8, 6,
           4, 2, 1,11,10,13, 7, 8,15, 9,12, 5, 6, 3, 0,14,  11, 8,12, 7, 1,14, 2,13, 6,15, 0, 9,10, 4, 5, 3 },
        { 12, 1,10,15, 9, 2, 6, 8, 0,13, 3, 4,14, 7, 5,11,  10,15, 4, 2, 7,12, 9, 5, 6, 1,13,14, 0,11, 3, 8,
           9,14,15, 5, 2, 8,12, 3, 7, 0, 4,10, 1,13,11, 6,   4, 3, 2,12, 9, 5,15,10,11,14, 1, 7, 6, 0, 8,13 },
        {  4,11, 2,14,15, 0, 8,13, 3,12, 9, 7, 5,10, 6, 1,  13, 0,11, 7, 4, 9, 1,10,14, 3, 5,12, 2,15, 8, 6,
           1, 4,11,13,12, 3, 7,14,10,15, 6, 8, 0, 5, 9, 2,   6,11,13, 8, 1, 4,10, 7, 9, 5, 0,15,14, 2, 3,12 },
        { 13, 2, 8, 4, 6,15,11, 1,10, 9, 3,14, 5, 0,12, 7,   1,15,13, 8,10, 3, 7, 4,12, 5, 6,11, 0,14, 9, 2,
           7,11, 4, 1, 9,12,14, 2, 0, 6,10,13,15, 3, 5, 8,   2, 1,14, 7, 4,10, 8,13,15,12, 9, 0, 3, 5, 6,11 }
    };

    /**
     * Llaves débiles de DES (sin contar los bits de paridad). Con ellas todas
     * las subllaves son iguales y cifrar dos veces devuelve el texto original.
     */
    private static final long[] LLAVES_DEBILES = {
        0x0101010101010101L, 0xFEFEFEFEFEFEFEFEL, 0xE0E0E0E0F1F1F1F1L, 0x1F1F1F1F0E0E0E0EL
    };

    private final long[] subllaves = new long[16];

    public CifradorDES(byte[] llave) {
        if (llave.length != 8) {
            throw new IllegalArgumentException(
                "La llave DES debe tener exactamente 8 bytes (tiene " + llave.length + ").");
        }
        if (esLlaveDebil(llave)) {
            throw new IllegalArgumentException(
                "Es una llave DÉBIL de DES: todas sus subllaves son iguales y cifrar dos veces "
                + "devuelve la imagen original. Usa otra llave.");
        }
        generarSubllaves(aLong(llave, 0));
    }

    public static boolean esLlaveDebil(byte[] llave) {
        long k = aLong(llave, 0) & 0xFEFEFEFEFEFEFEFEL; // ignorar bits de paridad
        for (long d : LLAVES_DEBILES) {
            if ((d & 0xFEFEFEFEFEFEFEFEL) == k) return true;
        }
        return false;
    }

    /** Toma los bits indicados por la tabla (numerados desde 1 = bit más significativo). */
    private static long permutar(long entrada, int bitsEntrada, int[] tabla) {
        long salida = 0;
        for (int posicion : tabla) {
            salida = (salida << 1) | ((entrada >>> (bitsEntrada - posicion)) & 1L);
        }
        return salida;
    }

    /** Key schedule: genera las 16 subllaves de 48 bits. */
    private void generarSubllaves(long llave) {
        long k56 = permutar(llave, 64, PC1);
        int c = (int) (k56 >>> 28) & 0x0FFFFFFF;  // mitad izquierda (28 bits)
        int d = (int) k56 & 0x0FFFFFFF;           // mitad derecha (28 bits)
        for (int i = 0; i < 16; i++) {
            c = rotar28(c, ROTACIONES[i]);
            d = rotar28(d, ROTACIONES[i]);
            long cd = ((long) c << 28) | d;
            subllaves[i] = permutar(cd, 56, PC2);
        }
    }

    private static int rotar28(int x, int n) {
        return ((x << n) | (x >>> (28 - n))) & 0x0FFFFFFF;
    }

    /** Función f de Feistel: expansión, XOR con subllave, S-boxes y permutación P. */
    private static int f(int r, long subllave) {
        long e = permutar(r & 0xFFFFFFFFL, 32, E) ^ subllave; // 48 bits
        int salidaS = 0;
        for (int i = 0; i < 8; i++) {
            int seis = (int) (e >>> (42 - 6 * i)) & 0x3F;      // 6 bits para la caja i
            int fila = ((seis & 0x20) >>> 4) | (seis & 0x01); // bits 1 y 6
            int columna = (seis >>> 1) & 0x0F;                // bits 2 a 5
            salidaS = (salidaS << 4) | S[i][fila * 16 + columna];
        }
        return (int) permutar(salidaS & 0xFFFFFFFFL, 32, P);
    }

    private long procesar(long bloque, boolean cifrar) {
        long ip = permutar(bloque, 64, IP);
        int l = (int) (ip >>> 32);
        int r = (int) ip;
        for (int i = 0; i < 16; i++) {
            long k = cifrar ? subllaves[i] : subllaves[15 - i];
            int nuevaR = l ^ f(r, k);
            l = r;
            r = nuevaR;
        }
        long preSalida = ((r & 0xFFFFFFFFL) << 32) | (l & 0xFFFFFFFFL); // se intercambian al final
        return permutar(preSalida, 64, FP);
    }

    @Override
    public void cifrarBloque(byte[] entrada, int inOff, byte[] salida, int outOff) {
        deLong(procesar(aLong(entrada, inOff), true), salida, outOff);
    }

    @Override
    public void descifrarBloque(byte[] entrada, int inOff, byte[] salida, int outOff) {
        deLong(procesar(aLong(entrada, inOff), false), salida, outOff);
    }

    private static long aLong(byte[] b, int off) {
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (b[off + i] & 0xFF);
        return v;
    }

    private static void deLong(long v, byte[] b, int off) {
        for (int i = 7; i >= 0; i--) {
            b[off + i] = (byte) v;
            v >>>= 8;
        }
    }

    @Override
    public int tamanoBloque() {
        return 8;
    }

    @Override
    public String nombre() {
        return "DES";
    }
}
