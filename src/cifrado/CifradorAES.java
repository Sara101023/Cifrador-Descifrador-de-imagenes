package cifrado;

/**
 * AES (Advanced Encryption Standard, FIPS-197) implementado desde cero.
 *
 *  - Bloque: 16 bytes, acomodados en una matriz "estado" de 4x4 bytes.
 *  - Llave: 16, 24 o 32 bytes  ->  10, 12 o 14 rondas.
 *
 * Cada ronda aplica 4 transformaciones:
 *   1. SubBytes     : sustituye cada byte usando la S-box (confusión, no lineal).
 *   2. ShiftRows    : rota las filas del estado (difusión entre columnas).
 *   3. MixColumns   : mezcla cada columna multiplicando en GF(2^8) (difusión).
 *   4. AddRoundKey  : XOR con la subllave de la ronda.
 *
 * Toda la aritmética de bytes es en el campo finito GF(2^8), con el
 * polinomio irreducible  x^8 + x^4 + x^3 + x + 1  (0x11B).
 *
 * El estado se guarda en un arreglo de 16 posiciones: estado[fila + 4*columna].
 */
public class CifradorAES implements CifradorBloque {

    private static final int[] SBOX = new int[256];
    private static final int[] SBOX_INV = new int[256];
    // Tablas de multiplicación en GF(2^8) por constantes de MixColumns
    private static final int[] MUL2 = new int[256], MUL3 = new int[256];
    private static final int[] MUL9 = new int[256], MUL11 = new int[256];
    private static final int[] MUL13 = new int[256], MUL14 = new int[256];

    static {
        // La S-box NO se copia de una tabla: se CALCULA como lo define el estándar.
        // S(b) = transformación afín( inverso multiplicativo de b en GF(2^8) )
        for (int b = 0; b < 256; b++) {
            int inv = (b == 0) ? 0 : inversoGF(b);
            int s = inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63;
            SBOX[b] = s;
            SBOX_INV[s] = b;
        }
        for (int i = 0; i < 256; i++) {
            MUL2[i] = multGF(i, 2);   MUL3[i] = multGF(i, 3);
            MUL9[i] = multGF(i, 9);   MUL11[i] = multGF(i, 11);
            MUL13[i] = multGF(i, 13); MUL14[i] = multGF(i, 14);
        }
    }

    /** Multiplicación en GF(2^8) módulo x^8 + x^4 + x^3 + x + 1 (algoritmo "del campesino ruso"). */
    static int multGF(int a, int b) {
        int r = 0;
        while (b != 0) {
            if ((b & 1) != 0) r ^= a;       // suma en GF(2^8) = XOR
            a <<= 1;                        // multiplicar por x
            if ((a & 0x100) != 0) a ^= 0x11B; // reducir módulo el polinomio
            b >>>= 1;
        }
        return r;
    }

    /** Inverso multiplicativo en GF(2^8): a^254 = a^-1 (porque a^255 = 1). */
    static int inversoGF(int a) {
        int r = 1;
        for (int i = 0; i < 254; i++) r = multGF(r, a);
        return r;
    }

    private static int rotl8(int x, int n) {
        return ((x << n) | (x >>> (8 - n))) & 0xFF;
    }

    // ------------------------------------------------------------------------

    private final int nr;            // número de rondas
    private final int[] w;           // llave expandida (palabras de 32 bits)
    private final int tamLlave;

    public CifradorAES(byte[] llave) {
        if (llave.length != 16 && llave.length != 24 && llave.length != 32) {
            throw new IllegalArgumentException(
                "La llave AES debe tener 16, 24 o 32 bytes (tiene " + llave.length + ").");
        }
        tamLlave = llave.length;
        int nk = llave.length / 4;   // palabras de la llave: 4, 6 u 8
        nr = nk + 6;                 // rondas: 10, 12 o 14
        w = expandirLlave(llave, nk, nr);
    }

    /** Key Expansion: genera 4*(nr+1) palabras a partir de la llave. */
    private static int[] expandirLlave(byte[] llave, int nk, int nr) {
        int[] w = new int[4 * (nr + 1)];
        for (int i = 0; i < nk; i++) {
            w[i] = ((llave[4 * i] & 0xFF) << 24) | ((llave[4 * i + 1] & 0xFF) << 16)
                 | ((llave[4 * i + 2] & 0xFF) << 8) | (llave[4 * i + 3] & 0xFF);
        }
        int rcon = 0x01;
        for (int i = nk; i < w.length; i++) {
            int temp = w[i - 1];
            if (i % nk == 0) {
                temp = subWord(Integer.rotateLeft(temp, 8)) ^ (rcon << 24); // RotWord, SubWord, Rcon
                rcon = multGF(rcon, 2);
            } else if (nk > 6 && i % nk == 4) {
                temp = subWord(temp); // paso extra solo en AES-256
            }
            w[i] = w[i - nk] ^ temp;
        }
        return w;
    }

    private static int subWord(int x) {
        return (SBOX[(x >>> 24) & 0xFF] << 24) | (SBOX[(x >>> 16) & 0xFF] << 16)
             | (SBOX[(x >>> 8) & 0xFF] << 8) | SBOX[x & 0xFF];
    }

    // ----------------------------------------------------------- transformaciones
    private void addRoundKey(int[] s, int ronda) {
        for (int c = 0; c < 4; c++) {
            int k = w[ronda * 4 + c];
            s[4 * c]     ^= (k >>> 24) & 0xFF;
            s[4 * c + 1] ^= (k >>> 16) & 0xFF;
            s[4 * c + 2] ^= (k >>> 8) & 0xFF;
            s[4 * c + 3] ^= k & 0xFF;
        }
    }

    private static void subBytes(int[] s, int[] caja) {
        for (int i = 0; i < 16; i++) s[i] = caja[s[i]];
    }

    /** Fila r se rota r posiciones a la izquierda. */
    private static void shiftRows(int[] s) {
        int[] t = s.clone();
        for (int r = 1; r < 4; r++)
            for (int c = 0; c < 4; c++)
                s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
    }

    private static void invShiftRows(int[] s) {
        int[] t = s.clone();
        for (int r = 1; r < 4; r++)
            for (int c = 0; c < 4; c++)
                s[r + 4 * c] = t[r + 4 * ((c - r + 4) % 4)];
    }

    /** Cada columna se multiplica por la matriz [2 3 1 1; 1 2 3 1; 1 1 2 3; 3 1 1 2] en GF(2^8). */
    private static void mixColumns(int[] s) {
        for (int c = 0; c < 4; c++) {
            int a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
            s[4 * c]     = MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3;
            s[4 * c + 1] = a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3;
            s[4 * c + 2] = a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3];
            s[4 * c + 3] = MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3];
        }
    }

    /** Matriz inversa: [14 11 13 9; 9 14 11 13; 13 9 14 11; 11 13 9 14]. */
    private static void invMixColumns(int[] s) {
        for (int c = 0; c < 4; c++) {
            int a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
            s[4 * c]     = MUL14[a0] ^ MUL11[a1] ^ MUL13[a2] ^ MUL9[a3];
            s[4 * c + 1] = MUL9[a0] ^ MUL14[a1] ^ MUL11[a2] ^ MUL13[a3];
            s[4 * c + 2] = MUL13[a0] ^ MUL9[a1] ^ MUL14[a2] ^ MUL11[a3];
            s[4 * c + 3] = MUL11[a0] ^ MUL13[a1] ^ MUL9[a2] ^ MUL14[a3];
        }
    }

    // ----------------------------------------------------------- cifrar / descifrar
    @Override
    public void cifrarBloque(byte[] entrada, int inOff, byte[] salida, int outOff) {
        int[] s = new int[16];
        for (int i = 0; i < 16; i++) s[i] = entrada[inOff + i] & 0xFF;

        addRoundKey(s, 0);
        for (int ronda = 1; ronda < nr; ronda++) {
            subBytes(s, SBOX);
            shiftRows(s);
            mixColumns(s);
            addRoundKey(s, ronda);
        }
        subBytes(s, SBOX);       // última ronda: sin MixColumns
        shiftRows(s);
        addRoundKey(s, nr);

        for (int i = 0; i < 16; i++) salida[outOff + i] = (byte) s[i];
    }

    @Override
    public void descifrarBloque(byte[] entrada, int inOff, byte[] salida, int outOff) {
        int[] s = new int[16];
        for (int i = 0; i < 16; i++) s[i] = entrada[inOff + i] & 0xFF;

        addRoundKey(s, nr);
        for (int ronda = nr - 1; ronda >= 1; ronda--) {
            invShiftRows(s);
            subBytes(s, SBOX_INV);
            addRoundKey(s, ronda);
            invMixColumns(s);
        }
        invShiftRows(s);
        subBytes(s, SBOX_INV);
        addRoundKey(s, 0);

        for (int i = 0; i < 16; i++) salida[outOff + i] = (byte) s[i];
    }

    @Override
    public int tamanoBloque() {
        return 16;
    }

    @Override
    public String nombre() {
        return "AES-" + (tamLlave * 8);
    }
}
