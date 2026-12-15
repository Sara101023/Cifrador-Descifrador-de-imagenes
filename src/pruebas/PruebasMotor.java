package pruebas;

import cifrado.*;
import cifrado.ModosOperacion.Modo;
import imagen.ArchivoCifrado;
import imagen.ImagenUtil;
import motor.MotorCriptografico;
import motor.MotorCriptografico.Algoritmo;
import motor.MotorCriptografico.Parametros;
import util.Hash;
import util.Hex;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.Random;

/**
 * Pruebas del motor criptográfico. Ejecutar con probar.bat.
 *
 * Comprueba:
 *  1. AES y DES contra los vectores oficiales de los estándares (FIPS-197 y FIPS 46).
 *  2. Que nuestras implementaciones de ECB/CBC/CFB dan EXACTAMENTE lo mismo que las de Java.
 *  3. Hill: matriz por su inversa = identidad, y cifrar/descifrar recupera los datos.
 *  4. RSA: generación de llaves, Miller-Rabin, compatibilidad con Java y descifrado con TCR.
 *  5. El motor completo con imágenes: cifrar -> exportar .cif -> leer -> descifrar -> SHA-256 igual.
 */
public class PruebasMotor {

    private static int pasan = 0, fallan = 0;
    private static final Random R = new Random(2026);

    public static void main(String[] args) throws Exception {
        System.out.println("=== 1. Vectores oficiales ===");
        vectorAES("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a");
        vectorAES("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191");
        vectorAES("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089");
        CifradorDES des = new CifradorDES(Hex.deHex("133457799BBCDFF1"));
        byte[] o = new byte[8];
        des.cifrarBloque(Hex.deHex("0123456789ABCDEF"), 0, o, 0);
        verificar("DES vector clásico 0123456789ABCDEF -> 85E813540F0AB405", Hex.aHex(o).equals("85E813540F0AB405"));
        verificar("DES detecta llave débil 0101010101010101", CifradorDES.esLlaveDebil(Hex.deHex("0101010101010101")));

        System.out.println("\n=== 2. Modos de operación vs. Java (javax.crypto) ===");
        for (int bits : new int[]{128, 192, 256}) {
            byte[] k = aleatorio(bits / 8);
            for (Modo m : Modo.values()) compararConJava("AES", k, new CifradorAES(k), m);
        }
        byte[] kd = GeneradorLlaves.llaveDES();
        for (Modo m : Modo.values()) compararConJava("DES", kd, new CifradorDES(kd), m);

        System.out.println("\n=== 3. Hill ===");
        for (int n = 2; n <= 8; n++) {
            int[][] k = GeneradorLlaves.matrizHill(n);
            CifradorHill h = new CifradorHill(k);
            verificar("Hill " + n + "x" + n + ": K · K^-1 = I (mod 256)", esIdentidad(multiplicar(k, h.getInversa())));
            byte[] datos = aleatorio(1000 + n);
            boolean ok = true;
            for (Modo m : Modo.values()) {
                byte[] iv = aleatorio(n);
                ok &= Arrays.equals(datos, ModosOperacion.descifrar(ModosOperacion.cifrar(datos, h, m, iv), h, m, iv));
            }
            verificar("Hill " + n + "x" + n + ": cifrar y descifrar en ECB, CBC y CFB", ok);
        }
        verificar("Hill rechaza matriz con determinante par [[2,0],[0,1]]", lanzaError(() -> new CifradorHill(new int[][]{{2, 0}, {0, 1}})));

        System.out.println("\n=== 4. RSA ===");
        SecureRandom sr = new SecureRandom();
        boolean mr = true;
        for (int i = 0; i < 3000; i++) {
            BigInteger x = BigInteger.valueOf(R.nextInt(1_000_000) + 2);
            mr &= CifradorRSA.esProbablePrimo(x, 20, sr) == x.isProbablePrime(50);
        }
        verificar("Miller-Rabin coincide con Java en 3000 números", mr);
        for (int bits : new int[]{512, 1024}) {
            long t0 = System.currentTimeMillis();
            CifradorRSA.Llaves k = GeneradorLlaves.llavesRSA(bits);
            long t = System.currentTimeMillis() - t0;
            BigInteger phi = k.p().subtract(BigInteger.ONE).multiply(k.q().subtract(BigInteger.ONE));
            verificar("RSA-" + bits + ": n tiene " + bits + " bits y e·d ≡ 1 mod φ(n)  (generada en " + t + " ms)",
                k.n().bitLength() == bits && k.e().multiply(k.d()).mod(phi).equals(BigInteger.ONE));
            byte[] datos = aleatorio(5000);
            byte[] c = CifradorRSA.cifrar(datos, k);
            verificar("RSA-" + bits + ": descifrar con TCR recupera los datos",
                Arrays.equals(datos, CifradorRSA.descifrar(c, datos.length, k)));
            CifradorRSA.Llaves sinFactores = new CifradorRSA.Llaves(k.n(), k.e(), k.d(), null, null);
            verificar("RSA-" + bits + ": descifrar sin TCR (c^d mod n) recupera los datos",
                Arrays.equals(datos, CifradorRSA.descifrar(c, datos.length, sinFactores)));
            // Compatibilidad: el primer bloque debe ser igual al que produce Java con RSA/ECB/NoPadding
            int kb = k.bytesModulo();
            byte[] bloque = new byte[kb];
            System.arraycopy(datos, 0, bloque, 1, kb - 1);
            PublicKey pub = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(k.n(), k.e()));
            Cipher j = Cipher.getInstance("RSA/ECB/NoPadding");
            j.init(Cipher.ENCRYPT_MODE, pub);
            verificar("RSA-" + bits + ": el bloque cifrado coincide con Java", Arrays.equals(j.doFinal(bloque), Arrays.copyOf(c, kb)));
        }
        verificar("Inverso modular (Euclides extendido): 17^-1 mod 3120 = 2753",
            CifradorRSA.inversoModular(BigInteger.valueOf(17), BigInteger.valueOf(3120)).intValue() == 2753);

        System.out.println("\n=== 5. Motor completo con imagen (cifrar -> .cif -> descifrar -> SHA-256) ===");
        BufferedImage img = imagenDePrueba(321, 207); // tamaño "raro" para probar bloques incompletos
        byte[] rgb = ImagenUtil.aBytes(img);
        File tmp = File.createTempFile("prueba", ".cif");
        tmp.deleteOnExit();
        CifradorRSA.Llaves rsa = GeneradorLlaves.llavesRSA(1024);
        for (Algoritmo alg : Algoritmo.values()) {
            for (Modo m : alg.usaModos() ? Modo.values() : new Modo[]{Modo.ECB}) {
                Parametros p = parametros(alg, m, rsa);
                ArchivoCifrado a = MotorCriptografico.cifrar(rgb, img.getWidth(), img.getHeight(), p);
                a.guardar(tmp);
                ArchivoCifrado leido = ArchivoCifrado.leer(tmp);
                byte[] rec = MotorCriptografico.descifrar(leido, p);
                boolean ok = Arrays.equals(Hash.sha256(rec), Hash.sha256(rgb)) && !Arrays.equals(a.datos(), rgb);
                // Con otra llave NO debe recuperarse
                byte[] malo = MotorCriptografico.descifrar(leido, parametros(alg, m, GeneradorLlaves.llavesRSA(1024)));
                ok &= !Arrays.equals(Hash.sha256(malo), Hash.sha256(rgb));
                verificar(String.format("%-18s SHA-256 coincide; con otra llave no", a.descripcion()), ok);
            }
        }
        // Guardar como PNG y BMP no altera los píxeles
        for (String ext : new String[]{"png", "bmp"}) {
            File f = File.createTempFile("prueba", "." + ext);
            f.deleteOnExit();
            ImagenUtil.guardar(img, f);
            verificar("Guardar y leer " + ext.toUpperCase() + " conserva el SHA-256",
                Arrays.equals(Hash.sha256(ImagenUtil.aBytes(ImagenUtil.leer(f).imagen())), Hash.sha256(rgb)));
        }

        System.out.println("\n=== 6. Rendimiento (imagen de 1920 x 1080 = 6.2 MB de datos RGB) ===");
        byte[] grande = aleatorio(1920 * 1080 * 3);
        for (Algoritmo alg : Algoritmo.values()) {
            Parametros p = parametros(alg, Modo.CBC, rsa);
            long t0 = System.currentTimeMillis();
            ArchivoCifrado a = MotorCriptografico.cifrar(grande, 1920, 1080, p);
            long t1 = System.currentTimeMillis();
            byte[] rec = MotorCriptografico.descifrar(a, p);
            long t2 = System.currentTimeMillis();
            System.out.printf("  %-16s cifrar %6d ms   descifrar %6d ms   %s%n", a.descripcion(), t1 - t0, t2 - t1,
                Arrays.equals(rec, grande) ? "OK" : "ERROR");
        }

        System.out.printf("%n=== RESULTADO: %d pruebas pasan, %d fallan ===%n", pasan, fallan);
        if (fallan > 0) System.exit(1);
    }

    // ------------------------------------------------------------------------
    private static Parametros parametros(Algoritmo alg, Modo m, CifradorRSA.Llaves rsa) {
        return switch (alg) {
            case AES -> new Parametros(alg, m, aleatorio(32), aleatorio(16), null, null);
            case DES -> new Parametros(alg, m, GeneradorLlaves.llaveDES(), aleatorio(8), null, null);
            case HILL -> new Parametros(alg, m, null, aleatorio(3), GeneradorLlaves.matrizHill(3), null);
            case RSA -> new Parametros(alg, m, null, null, null, rsa);
        };
    }

    private static void vectorAES(String llave, String esperado) {
        CifradorAES c = new CifradorAES(Hex.deHex(llave));
        byte[] pt = Hex.deHex("00112233445566778899aabbccddeeff");
        byte[] ct = new byte[16], dt = new byte[16];
        c.cifrarBloque(pt, 0, ct, 0);
        c.descifrarBloque(ct, 0, dt, 0);
        verificar(c.nombre() + " vector FIPS-197 -> " + esperado.toUpperCase(),
            Hex.aHex(ct).equalsIgnoreCase(esperado) && Arrays.equals(pt, dt));
    }

    private static void compararConJava(String alg, byte[] llave, CifradorBloque nuestro, Modo m) throws Exception {
        int b = nuestro.tamanoBloque();
        // En CFB se prueba también un tamaño que no es múltiplo del bloque
        byte[] datos = aleatorio(m == Modo.CFB ? 1000 * b + 5 : 1000 * b);
        byte[] iv = aleatorio(b);
        Cipher j = Cipher.getInstance(alg + "/" + m + "/NoPadding");
        SecretKeySpec ks = new SecretKeySpec(llave, alg);
        if (m == Modo.ECB) j.init(Cipher.ENCRYPT_MODE, ks);
        else j.init(Cipher.ENCRYPT_MODE, ks, new IvParameterSpec(iv));
        byte[] esperado = j.doFinal(datos);
        byte[] nuestroCifrado = ModosOperacion.cifrar(datos, nuestro, m, m == Modo.ECB ? null : iv);
        byte[] recuperado = ModosOperacion.descifrar(nuestroCifrado, nuestro, m, m == Modo.ECB ? null : iv);
        verificar(String.format("%-8s %s idéntico a Java y se descifra", nuestro.nombre(), m),
            Arrays.equals(esperado, nuestroCifrado) && Arrays.equals(datos, recuperado));
    }

    private static int[][] multiplicar(int[][] a, int[][] b) {
        int n = a.length;
        int[][] r = new int[n][n];
        for (int i = 0; i < n; i++)
            for (int j = 0; j < n; j++) {
                int s = 0;
                for (int k = 0; k < n; k++) s += a[i][k] * b[k][j];
                r[i][j] = s & 0xFF;
            }
        return r;
    }

    private static boolean esIdentidad(int[][] m) {
        for (int i = 0; i < m.length; i++)
            for (int j = 0; j < m.length; j++)
                if (m[i][j] != (i == j ? 1 : 0)) return false;
        return true;
    }

    private static BufferedImage imagenDePrueba(int w, int h) {
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setColor(Color.WHITE);
        g.fillRect(0, 0, w, h);
        g.setColor(Color.RED);
        g.fillOval(30, 20, 200, 160);
        g.setColor(Color.BLUE);
        g.fillRect(150, 60, 120, 80);
        g.dispose();
        return img;
    }

    private static byte[] aleatorio(int n) {
        byte[] b = new byte[n];
        R.nextBytes(b);
        return b;
    }

    private static boolean lanzaError(Runnable r) {
        try {
            r.run();
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }

    private static void verificar(String nombre, boolean ok) {
        System.out.println((ok ? "  [PASA]  " : "  [FALLA] ") + nombre);
        if (ok) pasan++; else fallan++;
    }
}
