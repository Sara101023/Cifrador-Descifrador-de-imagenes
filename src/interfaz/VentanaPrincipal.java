package interfaz;

import cifrado.CifradorDES;
import cifrado.CifradorHill;
import cifrado.CifradorRSA;
import cifrado.GeneradorLlaves;
import cifrado.ModosOperacion.Modo;
import imagen.ArchivoCifrado;
import imagen.ImagenUtil;
import imagen.ImagenUtil.ImagenCargada;
import motor.MotorCriptografico;
import motor.MotorCriptografico.Algoritmo;
import motor.MotorCriptografico.Parametros;
import util.Hash;
import util.Hex;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.image.BufferedImage;
import java.io.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Properties;
import java.util.concurrent.Callable;
import java.util.function.Consumer;

/**
 * Ventana principal. Módulos:
 *   1. Carga de archivos      2. Configuración      3. Generación de llaves
 *   4. Cifrado y descifrado   (+ visualización y verificación con SHA-256)
 */
public class VentanaPrincipal extends JFrame {

    private static final Color VERDE = new Color(0x1E7B34);
    private static final Color ROJO = new Color(0xB3261E);
    private static final Color GRIS = new Color(0x5F5F5F);

    // ===================================================================== estado
    private ImagenCargada original;
    private byte[] rgbOriginal;
    private byte[] hashOriginal;

    private ArchivoCifrado cifrado;
    private String origenCifrado;
    private long msCifrado = -1;

    private byte[] rgbRecuperado;
    private BufferedImage imgRecuperada;
    private long msDescifrado = -1;

    private CifradorRSA.Llaves llavesRSAGeneradas; // incluye p y q (permite descifrado con TCR)
    private boolean cargandoConfiguracion = false;
    private String formatoAnterior = "Hexadecimal";
    private File directorio;

    // ============================================================ 2. configuración
    private final JComboBox<Algoritmo> cbAlgoritmo = new JComboBox<>(Algoritmo.values());
    private final JComboBox<Modo> cbModo = new JComboBox<>(Modo.values());
    private final JComboBox<Integer> cbBitsAES = new JComboBox<>(new Integer[]{128, 192, 256});
    private final JSpinner spHill = new JSpinner(new SpinnerNumberModel(3, 2, 8, 1));
    private final JComboBox<Integer> cbBitsRSA = new JComboBox<>(new Integer[]{512, 1024, 2048});
    private final Tarjetas panelParametro = new Tarjetas();
    private final JLabel lblDescripcionModo = etiquetaAyuda("");

    // ============================================================ 3. llaves
    private final JComboBox<String> cbFormato = new JComboBox<>(new String[]{"Hexadecimal", "Texto"});
    private final JTextField txtLlave = campoMono();
    private final JLabel lblLlave = etiquetaAyuda("");
    private final JTextArea txtMatriz = areaMono(4);
    private final JLabel lblMatriz = etiquetaAyuda("");
    private final JTextArea txtN = areaMono(4), txtE = areaMono(1), txtD = areaMono(4);
    private final JLabel lblRSA = etiquetaAyuda("");
    private final JTextField txtIV = campoMono();
    private final JLabel lblIV = etiquetaAyuda("");
    private final JLabel lblTituloIV = new JLabel("Vector de inicialización (IV):");
    private final Tarjetas panelLlave = new Tarjetas();
    private final JPanel panelIV = new JPanel(new GridBagLayout());
    private final JPanel panelFormato = new JPanel(new BorderLayout(6, 0));
    private final JButton btnGenerarLlave = new JButton("Generar llave");
    private final JButton btnGenerarIV = new JButton("Generar IV");
    private final JButton btnGuardarLlaves = new JButton("Guardar llaves…");
    private final JButton btnCargarLlaves = new JButton("Cargar llaves…");

    // ============================================================ 1 y 4. archivos y operaciones
    private final JButton btnAbrirImagen = new JButton("Abrir imagen…");
    private final JButton btnAbrirCif = new JButton("Abrir datos cifrados (.cif)…");
    private final JButton btnVerRGB = new JButton("Ver componentes RGB…");
    private final JButton btnCifrar = new JButton("Cifrar");
    private final JButton btnDescifrar = new JButton("Descifrar");
    private final JButton btnExportarCif = new JButton("Exportar datos cifrados (.cif)…");
    private final JButton btnGuardarVista = new JButton("Guardar vista cifrada (PNG)…");
    private final JButton btnGuardarRecuperada = new JButton("Guardar imagen recuperada…");
    private final JProgressBar barra = new JProgressBar();

    // ============================================================ visualización
    private final PanelImagen pOriginal = new PanelImagen("Imagen original", "Abre una imagen\n(BMP, PNG, JPG, JPEG)\no arrástrala aquí");
    private final PanelImagen pCifrada = new PanelImagen("Imagen cifrada (visualización)", "Aquí aparecerán\nlos datos cifrados");
    private final PanelImagen pRecuperada = new PanelImagen("Imagen recuperada (descifrada)", "Aquí aparecerá\nla imagen descifrada");
    private final JCheckBox chkDiferencias = new JCheckBox("Mostrar mapa de diferencias (rojo = píxel distinto)");
    private final JTextArea txtReporte = new JTextArea();
    private final JLabel lblVerificacion = new JLabel(" ");
    private final JLabel lblEstado = new JLabel(" Abre una imagen para comenzar.");
    private final JLabel lblPixel = new JLabel(" ");

    public VentanaPrincipal() {
        super("Cifrado de imágenes — Hill · DES · AES · RSA  |  ECB · CBC · CFB");
        File carpetaImagenes = new File("imagenes");
        directorio = carpetaImagenes.isDirectory() ? carpetaImagenes.getAbsoluteFile() : new File(System.getProperty("user.home"));

        setDefaultCloseOperation(EXIT_ON_CLOSE);
        construir();
        conectarEventos();

        cbAlgoritmo.setSelectedItem(Algoritmo.AES);
        cbModo.setSelectedItem(Modo.CBC);
        cbBitsRSA.setSelectedItem(1024);
        configuracionCambiada();
        actualizarReporte();
        actualizarBotones();

        setSize(1360, 840);
        setMinimumSize(new Dimension(1100, 680));
        setLocationRelativeTo(null);
    }

    // =====================================================================
    //  CONSTRUCCIÓN DE LA INTERFAZ
    // =====================================================================
    private void construir() {
        JPanel izquierda = new PanelAjustado();
        izquierda.setLayout(new BoxLayout(izquierda, BoxLayout.Y_AXIS));
        izquierda.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
        izquierda.add(seccionArchivos());
        izquierda.add(seccionConfiguracion());
        izquierda.add(seccionLlaves());
        izquierda.add(seccionOperaciones());
        izquierda.add(Box.createVerticalGlue());

        JScrollPane scrollIzq = new JScrollPane(izquierda,
            ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED, ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        scrollIzq.getVerticalScrollBar().setUnitIncrement(16);
        scrollIzq.setPreferredSize(new Dimension(380, 600));
        scrollIzq.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, new Color(0xD0D0D0)));

        // Imágenes
        JPanel imagenes = new JPanel(new GridLayout(1, 3, 8, 0));
        imagenes.setBorder(BorderFactory.createEmptyBorder(6, 6, 4, 6));
        imagenes.add(pOriginal);
        imagenes.add(pCifrada);
        imagenes.add(pRecuperada);

        JPanel opcionesVista = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        opcionesVista.add(chkDiferencias);
        JPanel arriba = new JPanel(new BorderLayout());
        arriba.add(imagenes, BorderLayout.CENTER);
        arriba.add(opcionesVista, BorderLayout.SOUTH);

        // Reporte
        txtReporte.setEditable(false);
        txtReporte.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        txtReporte.setMargin(new Insets(6, 8, 6, 8));
        lblVerificacion.setFont(lblVerificacion.getFont().deriveFont(Font.BOLD, 14f));
        lblVerificacion.setOpaque(true);
        lblVerificacion.setBorder(BorderFactory.createEmptyBorder(6, 10, 6, 10));
        JPanel panelReporte = new JPanel(new BorderLayout());
        panelReporte.setBorder(BorderFactory.createTitledBorder("Información y verificación (SHA-256)"));
        panelReporte.add(lblVerificacion, BorderLayout.NORTH);
        panelReporte.add(new JScrollPane(txtReporte), BorderLayout.CENTER);

        JSplitPane centro = new JSplitPane(JSplitPane.VERTICAL_SPLIT, arriba, panelReporte);
        centro.setResizeWeight(0.62);
        centro.setBorder(null);

        // Barra de estado
        JPanel estado = new JPanel(new BorderLayout());
        estado.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createMatteBorder(1, 0, 0, 0, new Color(0xD0D0D0)),
            BorderFactory.createEmptyBorder(3, 6, 3, 6)));
        lblPixel.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        estado.add(lblEstado, BorderLayout.CENTER);
        estado.add(lblPixel, BorderLayout.EAST);

        // Arrastrar y soltar: una imagen o un archivo .cif sobre la ventana
        setTransferHandler(new TransferHandler() {
            @Override
            public boolean canImport(TransferSupport s) {
                return s.isDataFlavorSupported(java.awt.datatransfer.DataFlavor.javaFileListFlavor);
            }

            @Override
            public boolean importData(TransferSupport s) {
                try {
                    @SuppressWarnings("unchecked")
                    java.util.List<File> archivos = (java.util.List<File>) s.getTransferable()
                        .getTransferData(java.awt.datatransfer.DataFlavor.javaFileListFlavor);
                    if (archivos.isEmpty()) return false;
                    File f = archivos.get(0);
                    if (f.getName().toLowerCase().endsWith(".cif")) cargarCif(f);
                    else cargarImagen(f);
                    return true;
                } catch (Exception e) {
                    return false;
                }
            }
        });

        setLayout(new BorderLayout());
        add(scrollIzq, BorderLayout.WEST);
        add(centro, BorderLayout.CENTER);
        add(estado, BorderLayout.SOUTH);
    }

    private JPanel seccionArchivos() {
        Formulario f = new Formulario("1. Carga de archivos");
        f.fila(btnAbrirImagen);
        f.fila(btnAbrirCif);
        f.fila(btnVerRGB);
        return f.panel;
    }

    private JPanel seccionConfiguracion() {
        Formulario f = new Formulario("2. Configuración");
        f.campo("Algoritmo:", cbAlgoritmo);
        f.campo("Modo de operación:", cbModo);
        f.fila(lblDescripcionModo);

        panelParametro.agregar("AES", etiquetado("Tamaño de llave:", cbBitsAES));
        panelParametro.agregar("DES", etiquetado("Llave:", new JLabel("64 bits (56 efectivos + 8 de paridad)")));
        JPanel hill = new JPanel(new BorderLayout(6, 0));
        hill.add(new JLabel("Tamaño de matriz n:"), BorderLayout.WEST);
        JPanel spPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        spHill.setPreferredSize(new Dimension(60, spHill.getPreferredSize().height));
        spPanel.add(spHill);
        spPanel.add(new JLabel("   (bloque de n bytes)"));
        hill.add(spPanel, BorderLayout.CENTER);
        panelParametro.agregar("Hill", hill);
        panelParametro.agregar("RSA", etiquetado("Tamaño de llave (bits):", cbBitsRSA));
        f.fila(panelParametro);
        return f.panel;
    }

    private JPanel seccionLlaves() {
        Formulario f = new Formulario("3. Generación de llaves");

        panelFormato.add(new JLabel("Formato de llave e IV:"), BorderLayout.WEST);
        panelFormato.add(cbFormato, BorderLayout.CENTER);
        f.fila(panelFormato);

        // Tarjeta: llave simétrica (AES / DES)
        JPanel sim = new JPanel(new GridBagLayout());
        GridBagConstraints g = gbc();
        sim.add(new JLabel("Llave secreta:"), g);
        g.gridy++; sim.add(txtLlave, g);
        g.gridy++; sim.add(lblLlave, g);
        panelLlave.agregar("SIM", sim);

        // Tarjeta: Hill
        JPanel hill = new JPanel(new GridBagLayout());
        g = gbc();
        hill.add(new JLabel("Matriz llave K (una fila por línea):"), g);
        g.gridy++; hill.add(desplazable(txtMatriz), g);
        g.gridy++; hill.add(lblMatriz, g);
        panelLlave.agregar("Hill", hill);

        // Tarjeta: RSA
        JPanel rsa = new JPanel(new GridBagLayout());
        g = gbc();
        rsa.add(new JLabel("n = p·q  (módulo, público):"), g);
        g.gridy++; rsa.add(desplazable(txtN), g);
        g.gridy++; rsa.add(new JLabel("e  (exponente público):"), g);
        g.gridy++; rsa.add(desplazable(txtE), g);
        g.gridy++; rsa.add(new JLabel("d = e⁻¹ mod φ(n)  (exponente privado):"), g);
        g.gridy++; rsa.add(desplazable(txtD), g);
        g.gridy++; rsa.add(lblRSA, g);
        panelLlave.agregar("RSA", rsa);
        f.fila(panelLlave);

        // IV
        g = gbc();
        panelIV.add(lblTituloIV, g);
        g.gridy++; panelIV.add(txtIV, g);
        g.gridy++; panelIV.add(lblIV, g);
        f.fila(panelIV);

        f.fila(btnGenerarLlave, btnGenerarIV);
        f.fila(btnGuardarLlaves, btnCargarLlaves);
        return f.panel;
    }

    private JPanel seccionOperaciones() {
        Formulario f = new Formulario("4. Cifrado y descifrado");
        Font negrita = btnCifrar.getFont().deriveFont(Font.BOLD, 13f);
        btnCifrar.setFont(negrita);
        btnDescifrar.setFont(negrita);
        btnCifrar.setPreferredSize(new Dimension(100, 34));
        btnDescifrar.setPreferredSize(new Dimension(100, 34));
        f.fila(btnCifrar, btnDescifrar);
        barra.setIndeterminate(true);
        barra.setVisible(false);
        f.fila(barra);
        f.fila(btnExportarCif);
        f.fila(btnGuardarVista);
        f.fila(btnGuardarRecuperada);
        return f.panel;
    }

    private void conectarEventos() {
        cbAlgoritmo.addActionListener(e -> configuracionCambiada());
        cbModo.addActionListener(e -> configuracionCambiada());
        cbBitsAES.addActionListener(e -> configuracionCambiada());
        cbBitsRSA.addActionListener(e -> configuracionCambiada());
        spHill.addChangeListener(e -> configuracionCambiada());
        cbFormato.addActionListener(e -> formatoCambiado());

        DocumentListener alEscribir = new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { actualizarIndicadores(); }
            @Override public void removeUpdate(DocumentEvent e) { actualizarIndicadores(); }
            @Override public void changedUpdate(DocumentEvent e) { actualizarIndicadores(); }
        };
        for (javax.swing.text.JTextComponent t : new javax.swing.text.JTextComponent[]{txtLlave, txtIV, txtMatriz, txtN, txtE, txtD}) {
            t.getDocument().addDocumentListener(alEscribir);
        }
        DocumentListener rsaEditada = new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { revisarLlavesRSAEditadas(); }
            @Override public void removeUpdate(DocumentEvent e) { revisarLlavesRSAEditadas(); }
            @Override public void changedUpdate(DocumentEvent e) { revisarLlavesRSAEditadas(); }
        };
        txtN.getDocument().addDocumentListener(rsaEditada);
        txtD.getDocument().addDocumentListener(rsaEditada);

        btnAbrirImagen.addActionListener(e -> abrirImagen());
        btnAbrirCif.addActionListener(e -> abrirCif());
        btnVerRGB.addActionListener(e -> menuVerRGB());
        btnGenerarLlave.addActionListener(e -> generarLlave(true));
        btnGenerarIV.addActionListener(e -> generarIV());
        btnGuardarLlaves.addActionListener(e -> guardarLlaves());
        btnCargarLlaves.addActionListener(e -> cargarLlaves());
        btnCifrar.addActionListener(e -> cifrar());
        btnDescifrar.addActionListener(e -> descifrar());
        btnExportarCif.addActionListener(e -> exportarCif());
        btnGuardarVista.addActionListener(e -> guardarImagen(pCifrada.getImagen(), "vista_cifrada.png"));
        btnGuardarRecuperada.addActionListener(e -> guardarImagen(imgRecuperada, "imagen_recuperada.png"));
        chkDiferencias.addActionListener(e -> mostrarRecuperada());

        MouseAdapter inspector = new MouseAdapter() {
            @Override
            public void mouseMoved(MouseEvent e) {
                PanelImagen p = (PanelImagen) e.getSource();
                Point px = p.pixelEn(e.getPoint());
                if (px == null) { lblPixel.setText(" "); return; }
                int[] c = ImagenUtil.rgb(p.getImagen(), px.x, px.y);
                String nombre = p == pOriginal ? "Original" : p == pCifrada ? "Cifrada" : "Recuperada";
                lblPixel.setText(String.format("%s · píxel (%d, %d) → R=%3d G=%3d B=%3d  #%02X%02X%02X ",
                    nombre, px.x, px.y, c[0], c[1], c[2], c[0], c[1], c[2]));
            }

            @Override
            public void mouseExited(MouseEvent e) {
                lblPixel.setText(" ");
            }
        };
        for (PanelImagen p : new PanelImagen[]{pOriginal, pCifrada, pRecuperada}) {
            p.addMouseMotionListener(inspector);
            p.addMouseListener(inspector);
        }
    }

    // =====================================================================
    //  CONFIGURACIÓN Y LLAVES
    // =====================================================================
    private Algoritmo algoritmo() {
        return (Algoritmo) cbAlgoritmo.getSelectedItem();
    }

    private Modo modo() {
        return (Modo) cbModo.getSelectedItem();
    }

    private int tamHill() {
        return (Integer) spHill.getValue();
    }

    /** Bytes que debe tener el IV (= tamaño de bloque). */
    private int tamIV() {
        return MotorCriptografico.tamanoBloque(algoritmo(), tamHill());
    }

    /** Bytes que debe tener la llave AES o DES. */
    private int tamLlave() {
        return algoritmo() == Algoritmo.AES ? (Integer) cbBitsAES.getSelectedItem() / 8 : 8;
    }

    private void configuracionCambiada() {
        Algoritmo alg = algoritmo();
        boolean rsa = alg == Algoritmo.RSA;
        cbModo.setEnabled(!rsa);
        panelParametro.mostrar(alg.nombre);
        panelLlave.mostrar(switch (alg) {
            case HILL -> "Hill";
            case RSA -> "RSA";
            default -> "SIM";
        });
        panelIV.setVisible(!rsa);
        panelFormato.setVisible(!rsa);
        btnGenerarIV.setVisible(!rsa);
        boolean usaIV = !rsa && modo() != Modo.ECB;
        txtIV.setEnabled(usaIV);
        btnGenerarIV.setEnabled(usaIV);
        lblTituloIV.setText(usaIV ? "Vector de inicialización (IV):" : "Vector de inicialización (IV): no se usa en ECB");
        btnGenerarLlave.setText(rsa ? "Generar llaves RSA" : alg == Algoritmo.HILL ? "Generar matriz" : "Generar llave");

        lblDescripcionModo.setText(html(rsa
            ? "RSA cifra cada bloque por separado: c = m^e mod n. No usa modos de operación."
            : switch (modo()) {
                case ECB -> "ECB: cada bloque se cifra solo. Bloques iguales → cifrados iguales.";
                case CBC -> "CBC: C<sub>i</sub> = E(P<sub>i</sub> ⊕ C<sub>i-1</sub>), con C<sub>0</sub> = IV.";
                case CFB -> "CFB: C<sub>i</sub> = P<sub>i</sub> ⊕ E(C<sub>i-1</sub>), con C<sub>0</sub> = IV.";
            }));

        if (!cargandoConfiguracion) asegurarLlavesValidas();
        actualizarIndicadores();
        revalidate();
        repaint();
    }

    /** Si la llave/IV actuales no sirven para la nueva configuración, se generan unos nuevos. */
    private void asegurarLlavesValidas() {
        switch (algoritmo()) {
            case AES, DES -> {
                if (leerBytes(txtLlave.getText()) == null || leerBytes(txtLlave.getText()).length != tamLlave()) {
                    generarLlave(false);
                }
            }
            case HILL -> {
                try {
                    int[][] m = CifradorHill.parsearMatriz(txtMatriz.getText());
                    if (m.length != tamHill()) generarLlave(false);
                } catch (Exception e) {
                    generarLlave(false);
                }
            }
            case RSA -> {
                int bits = (Integer) cbBitsRSA.getSelectedItem();
                boolean sirve;
                try {
                    sirve = numero(txtN, "n").bitLength() == bits;
                } catch (Exception e) {
                    sirve = false;
                }
                if (!sirve) generarLlave(false);
            }
        }
        if (algoritmo() != Algoritmo.RSA) {
            byte[] iv = leerBytes(txtIV.getText());
            if (iv == null || iv.length != tamIV()) generarIV();
        }
    }

    /** Convierte el texto de llave/IV a bytes según el formato elegido (null si no es válido). */
    private byte[] leerBytes(String texto) {
        try {
            if (texto.isBlank()) return null;
            return "Hexadecimal".equals(cbFormato.getSelectedItem())
                ? Hex.deHex(texto)
                : texto.getBytes(StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private String mostrarBytes(byte[] b) {
        return "Hexadecimal".equals(cbFormato.getSelectedItem()) ? Hex.aHex(b) : new String(b, StandardCharsets.UTF_8);
    }

    private static boolean esImprimible(byte[] b) {
        for (byte x : b) if (x < 0x20 || x > 0x7E) return false;
        return true;
    }

    /** Al cambiar entre Hexadecimal y Texto se convierten la llave y el IV actuales. */
    private void formatoCambiado() {
        String nuevo = (String) cbFormato.getSelectedItem();
        if (nuevo.equals(formatoAnterior)) return;
        byte[] llave, iv;
        try {
            llave = "Hexadecimal".equals(formatoAnterior) ? Hex.deHex(txtLlave.getText()) : txtLlave.getText().getBytes(StandardCharsets.UTF_8);
            iv = "Hexadecimal".equals(formatoAnterior) ? Hex.deHex(txtIV.getText()) : txtIV.getText().getBytes(StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            llave = iv = new byte[0];
        }
        if ("Texto".equals(nuevo) && (!esImprimible(llave) || !esImprimible(iv))) {
            // Bytes aleatorios no se pueden escribir como texto: se generan unos nuevos con letras y números
            formatoAnterior = nuevo;
            generarLlave(false);
            generarIV();
            estado("Se generaron llave e IV nuevos con caracteres imprimibles (la llave anterior tenía bytes no imprimibles).");
        } else {
            formatoAnterior = nuevo;
            txtLlave.setText(mostrarBytes(llave));
            txtIV.setText(mostrarBytes(iv));
        }
        actualizarIndicadores();
    }

    /** Muestra junto a cada campo si la llave/IV es válida. */
    private void actualizarIndicadores() {
        switch (algoritmo()) {
            case AES, DES -> {
                byte[] k = leerBytes(txtLlave.getText());
                int req = tamLlave();
                if (k == null) indicar(lblLlave, false, "Llave vacía o con caracteres no válidos.");
                else if (k.length != req) indicar(lblLlave, false, k.length + " bytes — se requieren exactamente " + req + " (" + req * 8 + " bits).");
                else if (algoritmo() == Algoritmo.DES && CifradorDES.esLlaveDebil(k)) indicar(lblLlave, false, "Llave DÉBIL de DES. Usa otra.");
                else indicar(lblLlave, true, req + " bytes = " + req * 8 + " bits. Llave válida.");
            }
            case HILL -> {
                try {
                    int[][] m = CifradorHill.parsearMatriz(txtMatriz.getText());
                    if (m.length != tamHill()) {
                        indicar(lblMatriz, false, "La matriz es " + m.length + "x" + m.length + ", pero n = " + tamHill() + ".");
                    } else {
                        for (int[] fila : m) if (fila.length != m.length) throw new IllegalArgumentException("La matriz no es cuadrada.");
                        BigInteger det = CifradorHill.determinante(m);
                        int detMod = det.mod(BigInteger.valueOf(256)).intValue();
                        boolean ok = det.testBit(0);
                        indicar(lblMatriz, ok, "det = " + det + "  →  mod 256 = " + detMod
                            + (ok ? " (impar: invertible)" : " (par: NO invertible mod 256)"));
                    }
                } catch (Exception e) {
                    indicar(lblMatriz, false, e.getMessage());
                }
            }
            case RSA -> {
                try {
                    CifradorRSA.Llaves k = leerLlavesRSA();
                    String txt = "n de " + k.bits() + " bits (" + k.bytesModulo() + " bytes). ";
                    if (k.d() == null) indicar(lblRSA, true, txt + "Solo llave pública: permite cifrar, no descifrar.");
                    else {
                        CifradorRSA.validar(k, true);
                        indicar(lblRSA, true, txt + "Par de llaves válido.");
                    }
                } catch (Exception e) {
                    indicar(lblRSA, false, e.getMessage());
                }
            }
        }
        if (algoritmo() != Algoritmo.RSA) {
            if (modo() == Modo.ECB) {
                indicar(lblIV, null, "ECB no necesita IV.");
            } else {
                byte[] iv = leerBytes(txtIV.getText());
                int req = tamIV();
                if (iv == null) indicar(lblIV, false, "IV vacío o con caracteres no válidos.");
                else if (iv.length != req) indicar(lblIV, false, iv.length + " bytes — el IV debe medir " + req + " bytes (un bloque).");
                else indicar(lblIV, true, req + " bytes (tamaño de bloque). IV válido.");
            }
        }
    }

    private void indicar(JLabel l, Boolean ok, String texto) {
        String simbolo = ok == null ? "" : ok ? "✔ " : "✘ ";
        l.setForeground(ok == null ? GRIS : ok ? VERDE : ROJO);
        l.setText(html(simbolo + escapar(texto)));
    }

    /** HTML con ancho fijo: así las etiquetas largas se acomodan en varias líneas. */
    private static String html(String contenido) {
        return "<html><div style='width:270px'>" + contenido + "</div></html>";
    }

    private static String escapar(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    // ------------------------------------------------------------------ generación
    private void generarLlave(boolean avisar) {
        switch (algoritmo()) {
            case AES, DES -> {
                byte[] k;
                if ("Texto".equals(cbFormato.getSelectedItem())) {
                    k = textoAleatorio(tamLlave());
                } else {
                    k = algoritmo() == Algoritmo.AES ? GeneradorLlaves.llaveAES(tamLlave() * 8) : GeneradorLlaves.llaveDES();
                }
                txtLlave.setText(mostrarBytes(k));
                if (avisar) estado("Llave " + algoritmo().nombre + " de " + k.length * 8 + " bits generada con SecureRandom.");
            }
            case HILL -> {
                int[][] m = GeneradorLlaves.matrizHill(tamHill());
                txtMatriz.setText(CifradorHill.aTexto(m));
                if (avisar) estado("Matriz de Hill " + tamHill() + "x" + tamHill() + " invertible mod 256 generada.");
            }
            case RSA -> generarRSA();
        }
    }

    private void generarIV() {
        byte[] iv = "Texto".equals(cbFormato.getSelectedItem())
            ? textoAleatorio(tamIV())
            : GeneradorLlaves.bytesAleatorios(tamIV());
        txtIV.setText(mostrarBytes(iv));
    }

    private static byte[] textoAleatorio(int n) {
        String alfabeto = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        SecureRandom r = GeneradorLlaves.aleatorio();
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) b[i] = (byte) alfabeto.charAt(r.nextInt(alfabeto.length()));
        return b;
    }

    private void generarRSA() {
        int bits = (Integer) cbBitsRSA.getSelectedItem();
        enSegundoPlano("Generando par de llaves RSA de " + bits + " bits (buscando primos p y q)…",
            () -> GeneradorLlaves.llavesRSA(bits),
            k -> {
                mostrarLlavesRSA(k);
                estado("Llaves RSA de " + bits + " bits generadas. p y q tienen " + k.p().bitLength()
                    + " y " + k.q().bitLength() + " bits.");
            });
    }

    private void mostrarLlavesRSA(CifradorRSA.Llaves k) {
        llavesRSAGeneradas = k;
        txtN.setText(k.n().toString());
        txtE.setText(k.e().toString());
        txtD.setText(k.d() == null ? "" : k.d().toString());
        llavesRSAGeneradas = k; // se reasigna porque editar los campos puede borrarla
        txtN.setCaretPosition(0);
        txtD.setCaretPosition(0);
        actualizarIndicadores();
    }

    /** Si el usuario edita n o d a mano, ya no se pueden usar p y q guardados. */
    private void revisarLlavesRSAEditadas() {
        if (llavesRSAGeneradas == null) return;
        String n = txtN.getText().trim(), d = txtD.getText().trim();
        if (!n.equals(llavesRSAGeneradas.n().toString())
            || (llavesRSAGeneradas.d() != null && !d.equals(llavesRSAGeneradas.d().toString()))) {
            llavesRSAGeneradas = null;
        }
    }

    private CifradorRSA.Llaves leerLlavesRSA() {
        BigInteger n = numero(txtN, "n"), e = numero(txtE, "e");
        BigInteger d = txtD.getText().isBlank() ? null : numero(txtD, "d");
        BigInteger p = null, q = null;
        if (llavesRSAGeneradas != null && llavesRSAGeneradas.n().equals(n) && d != null
            && d.equals(llavesRSAGeneradas.d())) {
            p = llavesRSAGeneradas.p();
            q = llavesRSAGeneradas.q();
        }
        return new CifradorRSA.Llaves(n, e, d, p, q);
    }

    private static BigInteger numero(JTextArea t, String nombre) {
        String s = t.getText().replaceAll("\\s", "");
        if (s.isEmpty()) throw new IllegalArgumentException("Falta el valor de " + nombre + ".");
        try {
            return new BigInteger(s);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(nombre + " debe ser un número entero en decimal.");
        }
    }

    /** Reúne y VALIDA todos los parámetros. Lanza un error con explicación si algo está mal. */
    private Parametros parametros(boolean paraDescifrar) {
        Algoritmo alg = algoritmo();
        Modo modo = modo();
        byte[] llave = null, iv = null;
        int[][] matriz = null;
        CifradorRSA.Llaves rsa = null;
        switch (alg) {
            case AES, DES -> {
                llave = leerBytes(txtLlave.getText());
                if (llave == null) throw new IllegalArgumentException("La llave está vacía o tiene caracteres no válidos.");
                if (llave.length != tamLlave()) {
                    throw new IllegalArgumentException("La llave " + alg.nombre + " debe tener " + tamLlave()
                        + " bytes y tiene " + llave.length + ".");
                }
            }
            case HILL -> {
                matriz = CifradorHill.parsearMatriz(txtMatriz.getText());
                if (matriz.length != tamHill()) {
                    throw new IllegalArgumentException("La matriz es " + matriz.length + "x" + matriz.length
                        + " pero el tamaño seleccionado es n = " + tamHill() + ".");
                }
            }
            case RSA -> {
                rsa = leerLlavesRSA();
                CifradorRSA.validar(rsa, paraDescifrar);
            }
        }
        if (alg != Algoritmo.RSA && modo != Modo.ECB) {
            iv = leerBytes(txtIV.getText());
            if (iv == null) throw new IllegalArgumentException("El IV está vacío o tiene caracteres no válidos.");
            if (iv.length != tamIV()) {
                throw new IllegalArgumentException("El IV debe tener " + tamIV() + " bytes (tamaño de bloque de "
                    + alg.nombre + ") y tiene " + iv.length + ".");
            }
        }
        return new Parametros(alg, modo, llave, iv, matriz, rsa);
    }

    // ------------------------------------------------------------------ guardar / cargar llaves
    private void guardarLlaves() {
        Properties pr = new Properties();
        Algoritmo alg = algoritmo();
        pr.setProperty("algoritmo", alg.nombre);
        try {
            switch (alg) {
                case AES, DES -> {
                    byte[] k = leerBytes(txtLlave.getText());
                    if (k == null) throw new IllegalArgumentException("La llave no es válida.");
                    pr.setProperty("llave.hex", Hex.aHex(k));
                }
                case HILL -> pr.setProperty("matriz", txtMatriz.getText().trim().replace("\n", ";"));
                case RSA -> {
                    CifradorRSA.Llaves k = leerLlavesRSA();
                    pr.setProperty("rsa.n", k.n().toString());
                    pr.setProperty("rsa.e", k.e().toString());
                    if (k.d() != null) {
                        int r = JOptionPane.showConfirmDialog(this,
                            "¿Incluir la llave PRIVADA (d) en el archivo?\n\n"
                            + "Sí: se podrá descifrar con este archivo.\n"
                            + "No: solo se guarda la llave pública (n, e), que sirve para cifrar.",
                            "Guardar llaves RSA", JOptionPane.YES_NO_CANCEL_OPTION);
                        if (r == JOptionPane.CANCEL_OPTION || r == JOptionPane.CLOSED_OPTION) return;
                        if (r == JOptionPane.YES_OPTION) {
                            pr.setProperty("rsa.d", k.d().toString());
                            if (k.tieneFactores()) {
                                pr.setProperty("rsa.p", k.p().toString());
                                pr.setProperty("rsa.q", k.q().toString());
                            }
                        }
                    }
                }
            }
            if (alg != Algoritmo.RSA && modo() != Modo.ECB) {
                byte[] iv = leerBytes(txtIV.getText());
                if (iv != null) pr.setProperty("iv.hex", Hex.aHex(iv));
            }
        } catch (Exception ex) {
            error("No se pueden guardar las llaves: " + ex.getMessage());
            return;
        }
        File f = elegirGuardar("llaves_" + alg.nombre.toLowerCase() + ".llave", "Archivo de llaves (*.llave)", "llave");
        if (f == null) return;
        try (Writer w = new OutputStreamWriter(new FileOutputStream(f), StandardCharsets.UTF_8)) {
            pr.store(w, "Llaves del Cifrador de Imagenes - MANTENER EN SECRETO");
            estado("Llaves guardadas en " + f.getName());
        } catch (IOException ex) {
            error("No se pudo guardar: " + ex.getMessage());
        }
    }

    private void cargarLlaves() {
        File f = elegirAbrir("Archivo de llaves (*.llave)", "llave");
        if (f == null) return;
        Properties pr = new Properties();
        try (Reader r = new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8)) {
            pr.load(r);
            Algoritmo alg = Algoritmo.deNombre(pr.getProperty("algoritmo", ""));
            cargandoConfiguracion = true;
            cbAlgoritmo.setSelectedItem(alg);
            switch (alg) {
                case AES, DES -> {
                    byte[] k = Hex.deHex(pr.getProperty("llave.hex", ""));
                    if (alg == Algoritmo.AES) cbBitsAES.setSelectedItem(k.length * 8);
                    ponerBytes(txtLlave, k);
                }
                case HILL -> {
                    int[][] m = CifradorHill.parsearMatriz(pr.getProperty("matriz", ""));
                    spHill.setValue(m.length);
                    txtMatriz.setText(CifradorHill.aTexto(m));
                }
                case RSA -> {
                    BigInteger n = new BigInteger(pr.getProperty("rsa.n"));
                    BigInteger e = new BigInteger(pr.getProperty("rsa.e"));
                    String d = pr.getProperty("rsa.d"), p = pr.getProperty("rsa.p"), q = pr.getProperty("rsa.q");
                    seleccionarBitsRSA(n.bitLength());
                    mostrarLlavesRSA(new CifradorRSA.Llaves(n, e,
                        d == null ? null : new BigInteger(d),
                        p == null ? null : new BigInteger(p),
                        q == null ? null : new BigInteger(q)));
                }
            }
            String iv = pr.getProperty("iv.hex");
            if (iv != null) ponerBytes(txtIV, Hex.deHex(iv));
            estado("Llaves cargadas desde " + f.getName());
        } catch (Exception ex) {
            error("No se pudo leer el archivo de llaves: " + ex.getMessage());
        } finally {
            configuracionCambiada();
            cargandoConfiguracion = false;
        }
    }

    /** Pone bytes en un campo; si no son texto imprimible cambia el formato a hexadecimal. */
    private void ponerBytes(JTextField campo, byte[] b) {
        if ("Texto".equals(cbFormato.getSelectedItem()) && !esImprimible(b)) {
            formatoAnterior = "Hexadecimal";
            cbFormato.setSelectedItem("Hexadecimal");
        }
        campo.setText(mostrarBytes(b));
    }

    private void seleccionarBitsRSA(int bits) {
        boolean existe = false;
        for (int i = 0; i < cbBitsRSA.getItemCount(); i++) existe |= cbBitsRSA.getItemAt(i) == bits;
        if (!existe) cbBitsRSA.addItem(bits);
        cbBitsRSA.setSelectedItem(bits);
    }

    // =====================================================================
    //  ARCHIVOS
    // =====================================================================
    private void abrirImagen() {
        File f = elegirAbrir("Imágenes (BMP, PNG, JPG, JPEG)", "bmp", "png", "jpg", "jpeg");
        if (f != null) cargarImagen(f);
    }

    void cargarImagen(File f) {
        try {
            original = ImagenUtil.leer(f);
            rgbOriginal = ImagenUtil.aBytes(original.imagen());
            hashOriginal = Hash.sha256(rgbOriginal);
            pOriginal.setImagen(original.imagen());
            pOriginal.setTitulo("Imagen original — " + f.getName());
            // Al abrir una imagen nueva se descartan resultados anteriores
            cifrado = null;
            pCifrada.setImagen(null);
            limpiarRecuperada();
            estado("Imagen cargada: " + f.getName() + " (" + original.ancho() + " x " + original.alto() + " px).");
        } catch (Exception ex) {
            error("No se pudo abrir la imagen:\n" + ex.getMessage());
        }
        actualizarReporte();
        actualizarBotones();
    }

    private void abrirCif() {
        File f = elegirAbrir("Datos cifrados (*.cif)", "cif");
        if (f != null) cargarCif(f);
    }

    void cargarCif(File f) {
        try {
            ArchivoCifrado a = ArchivoCifrado.leer(f);
            cifrado = a;
            origenCifrado = "archivo " + f.getName();
            msCifrado = -1;
            pCifrada.setImagen(ImagenUtil.deBytes(a.datos(), a.ancho(), a.alto()));
            limpiarRecuperada();
            aplicarConfiguracionDe(a);
            estado("Datos cifrados cargados (" + a.descripcion() + "). Escribe o carga la llave y pulsa Descifrar.");
        } catch (Exception ex) {
            error("No se pudo abrir el archivo cifrado:\n" + ex.getMessage());
        }
        actualizarReporte();
        actualizarBotones();
    }

    /** Ajusta algoritmo, modo, tamaño e IV para que coincidan con los datos cifrados. */
    private void aplicarConfiguracionDe(ArchivoCifrado a) {
        cargandoConfiguracion = true;
        try {
            Algoritmo alg = Algoritmo.deNombre(a.algoritmo());
            cbAlgoritmo.setSelectedItem(alg);
            switch (alg) {
                case AES -> cbBitsAES.setSelectedItem(a.parametro());
                case HILL -> spHill.setValue(a.parametro());
                case RSA -> seleccionarBitsRSA(a.parametro());
                default -> { }
            }
            if (alg.usaModos()) cbModo.setSelectedItem(Modo.valueOf(a.modo()));
            if (a.iv().length > 0) ponerBytes(txtIV, a.iv());
        } finally {
            configuracionCambiada();
            cargandoConfiguracion = false;
        }
    }

    private void exportarCif() {
        if (cifrado == null) return;
        File f = elegirGuardar("datos_cifrados.cif", "Datos cifrados (*.cif)", "cif");
        if (f == null) return;
        try {
            cifrado.guardar(f);
            estado(String.format("Datos cifrados exportados: %s (%,d bytes). La llave NO se guarda en este archivo.",
                f.getName(), f.length()));
        } catch (IOException ex) {
            error("No se pudo exportar: " + ex.getMessage());
        }
    }

    private void guardarImagen(BufferedImage img, String nombreSugerido) {
        if (img == null) return;
        JFileChooser fc = new JFileChooser(directorio);
        fc.setFileFilter(new FileNameExtensionFilter("PNG (sin pérdida)", "png"));
        fc.addChoosableFileFilter(new FileNameExtensionFilter("BMP (sin pérdida)", "bmp"));
        fc.setSelectedFile(new File(directorio, nombreSugerido));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File f = fc.getSelectedFile();
        String n = f.getName().toLowerCase();
        if (n.endsWith(".jpg") || n.endsWith(".jpeg")) {
            error("No se guarda en JPG: su compresión con pérdida cambia los píxeles,\n"
                + "y el SHA-256 ya no coincidiría con el original. Usa PNG o BMP.");
            return;
        }
        if (!n.endsWith(".png") && !n.endsWith(".bmp")) {
            String ext = fc.getFileFilter().getDescription().startsWith("BMP") ? ".bmp" : ".png";
            f = new File(f.getParentFile(), f.getName() + ext);
        }
        if (!confirmarSobrescribir(f)) return;
        try {
            ImagenUtil.guardar(img, f);
            directorio = f.getParentFile();
            estado("Imagen guardada en " + f.getAbsolutePath());
        } catch (IOException ex) {
            error("No se pudo guardar: " + ex.getMessage());
        }
    }

    private void menuVerRGB() {
        JPopupMenu menu = new JPopupMenu();
        agregarOpcionRGB(menu, "Imagen original", pOriginal.getImagen());
        agregarOpcionRGB(menu, "Imagen cifrada (visualización)", pCifrada.getImagen());
        agregarOpcionRGB(menu, "Imagen recuperada", imgRecuperada);
        menu.show(btnVerRGB, 0, btnVerRGB.getHeight());
    }

    private void agregarOpcionRGB(JPopupMenu menu, String nombre, BufferedImage img) {
        JMenuItem item = new JMenuItem(nombre);
        item.setEnabled(img != null);
        item.addActionListener(e -> new DialogoPixeles(this, nombre, img).setVisible(true));
        menu.add(item);
    }

    // =====================================================================
    //  CIFRAR / DESCIFRAR
    // =====================================================================
    private void cifrar() {
        if (original == null) {
            error("Primero abre una imagen.");
            return;
        }
        Parametros p;
        try {
            p = parametros(false);
        } catch (Exception ex) {
            error(ex.getMessage());
            return;
        }
        int w = original.ancho(), h = original.alto();
        byte[] rgb = rgbOriginal;
        long[] t = new long[1];
        enSegundoPlano("Cifrando…", () -> {
            long t0 = System.nanoTime();
            ArchivoCifrado a = MotorCriptografico.cifrar(rgb, w, h, p);
            t[0] = (System.nanoTime() - t0) / 1_000_000;
            return new Object[]{a, ImagenUtil.deBytes(a.datos(), w, h)};
        }, r -> {
            cifrado = (ArchivoCifrado) r[0];
            origenCifrado = "cifrados en esta sesión";
            msCifrado = t[0];
            pCifrada.setImagen((BufferedImage) r[1]);
            limpiarRecuperada();
            estado("Cifrado con " + cifrado.descripcion() + " en " + msCifrado + " ms. Ahora puedes Descifrar o Exportar los datos.");
            actualizarReporte();
            actualizarBotones();
        });
    }

    private void descifrar() {
        if (cifrado == null) {
            error("No hay datos cifrados. Cifra una imagen o abre un archivo .cif.");
            return;
        }
        Parametros p;
        try {
            p = parametros(true);
        } catch (Exception ex) {
            error(ex.getMessage());
            return;
        }
        String actual = ArchivoCifrado.descripcion(p.algoritmo().nombre, MotorCriptografico.parametro(p), p.modo().name());
        if (!actual.equals(cifrado.descripcion())) {
            int r = JOptionPane.showConfirmDialog(this,
                "Los datos se cifraron con:  " + cifrado.descripcion() + "\n"
                + "La configuración actual es:  " + actual + "\n\n"
                + "Con una configuración distinta la imagen NO se recuperará.\n¿Descifrar de todos modos?",
                "Configuración diferente", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (r != JOptionPane.YES_OPTION) return;
        }
        if (p.algoritmo() == Algoritmo.RSA && cifrado.datos().length % p.llavesRSA().bytesModulo() != 0) {
            error("Estos datos no se cifraron con una llave RSA de " + p.llavesRSA().bits() + " bits.");
            return;
        }
        ArchivoCifrado a = cifrado;
        long[] t = new long[1];
        enSegundoPlano("Descifrando…", () -> {
            long t0 = System.nanoTime();
            byte[] rgb = MotorCriptografico.descifrar(a, p);
            t[0] = (System.nanoTime() - t0) / 1_000_000;
            return new Object[]{rgb, ImagenUtil.deBytes(rgb, a.ancho(), a.alto())};
        }, r -> {
            rgbRecuperado = (byte[]) r[0];
            imgRecuperada = (BufferedImage) r[1];
            msDescifrado = t[0];
            mostrarRecuperada();
            boolean ok = Arrays.equals(Hash.sha256(rgbRecuperado), cifrado.hashOriginal());
            estado(ok ? "Descifrado correcto: el SHA-256 coincide con el de la imagen original."
                      : "Descifrado terminado, pero el SHA-256 NO coincide (¿llave, IV o modo incorrectos?).");
            actualizarReporte();
            actualizarBotones();
        });
    }

    private void limpiarRecuperada() {
        rgbRecuperado = null;
        imgRecuperada = null;
        msDescifrado = -1;
        chkDiferencias.setSelected(false);
        pRecuperada.setImagen(null);
    }

    private void mostrarRecuperada() {
        if (imgRecuperada == null) {
            pRecuperada.setImagen(null);
            return;
        }
        byte[] referencia = referenciaParaComparar();
        if (chkDiferencias.isSelected() && referencia != null) {
            pRecuperada.setImagen(ImagenUtil.mapaDiferencias(referencia, rgbRecuperado, cifrado.ancho(), cifrado.alto()));
            pRecuperada.setTitulo("Mapa de diferencias (negro = igual, rojo = distinto)");
        } else {
            pRecuperada.setImagen(imgRecuperada);
            pRecuperada.setTitulo("Imagen recuperada (descifrada)");
        }
    }

    /** RGB de la original cargada, si es la misma imagen que se cifró (mismas dimensiones). */
    private byte[] referenciaParaComparar() {
        if (rgbOriginal == null || cifrado == null) return null;
        if (original.ancho() != cifrado.ancho() || original.alto() != cifrado.alto()) return null;
        return rgbOriginal;
    }

    // =====================================================================
    //  REPORTE
    // =====================================================================
    private void actualizarReporte() {
        StringBuilder sb = new StringBuilder();
        if (original != null) {
            int w = original.ancho(), h = original.alto();
            titulo(sb, "IMAGEN ORIGINAL");
            linea(sb, "Archivo", original.archivo().getName());
            linea(sb, "Formato", original.formato());
            linea(sb, "Dimensiones", String.format("%d x %d píxeles  (%,d píxeles)", w, h, (long) w * h));
            linea(sb, "Tamaño del archivo", String.format("%,d bytes", original.tamanoArchivo()));
            linea(sb, "Secuencia RGB", String.format("%,d bytes  (3 bytes por píxel: R, G, B)", rgbOriginal.length));
            linea(sb, "Primeros bytes", primerosBytes(rgbOriginal));
            linea(sb, "SHA-256 (RGB)", Hex.aHex(hashOriginal));
        }
        if (cifrado != null) {
            titulo(sb, "DATOS CIFRADOS");
            linea(sb, "Origen", origenCifrado);
            linea(sb, "Configuración", cifrado.descripcion());
            linea(sb, "Dimensiones", cifrado.ancho() + " x " + cifrado.alto() + " píxeles");
            if (cifrado.iv().length > 0) linea(sb, "IV", Hex.aHex(cifrado.iv()));
            String tam = String.format("%,d bytes", cifrado.datos().length);
            if (cifrado.datos().length != cifrado.longitudOriginal()) {
                tam += String.format("  (%+.2f %% respecto a los %,d bytes originales)",
                    100.0 * (cifrado.datos().length - cifrado.longitudOriginal()) / cifrado.longitudOriginal(),
                    cifrado.longitudOriginal());
            }
            linea(sb, "Datos cifrados", tam);
            linea(sb, "Primeros bytes", primerosBytes(cifrado.datos()));
            if (msCifrado >= 0) linea(sb, "Tiempo de cifrado", msCifrado + " ms");
            linea(sb, "SHA-256 original", Hex.aHex(cifrado.hashOriginal()) + "  (guardado en el .cif)");
        }
        if (rgbRecuperado != null) {
            byte[] hashRec = Hash.sha256(rgbRecuperado);
            boolean igualGuardado = Arrays.equals(hashRec, cifrado.hashOriginal());
            titulo(sb, "IMAGEN RECUPERADA (DESCIFRADA)");
            linea(sb, "Tiempo de descifrado", msDescifrado + " ms");
            linea(sb, "SHA-256 recuperada", Hex.aHex(hashRec));
            linea(sb, "SHA-256 original", Hex.aHex(cifrado.hashOriginal()));
            linea(sb, "¿Coinciden?", igualGuardado ? "SÍ" : "NO");
            byte[] ref = referenciaParaComparar();
            if (ref != null) {
                int dif = ImagenUtil.pixelesDiferentes(ref, rgbRecuperado);
                int total = cifrado.ancho() * cifrado.alto();
                linea(sb, "Píxeles diferentes", String.format("%,d de %,d  (%.2f %%)", dif, total, 100.0 * dif / total));
            }
            if (igualGuardado) {
                verificacion(true, "✔  VERIFICADO: el SHA-256 de la imagen recuperada es idéntico al de la original. Se recuperó sin pérdida.");
            } else {
                verificacion(false, "✘  NO COINCIDE: el SHA-256 es distinto. La llave, el IV o el modo no son los que se usaron al cifrar.");
            }
        } else {
            verificacion(null, cifrado != null ? "Pulsa Descifrar para recuperar la imagen y verificarla con SHA-256."
                : original != null ? "Configura el algoritmo y la llave, y pulsa Cifrar." : "Abre una imagen para comenzar.");
        }
        txtReporte.setText(sb.toString());
        txtReporte.setCaretPosition(0);
    }

    private static void titulo(StringBuilder sb, String t) {
        if (sb.length() > 0) sb.append('\n');
        sb.append("── ").append(t).append(' ').append("─".repeat(Math.max(3, 60 - t.length()))).append('\n');
    }

    private static void linea(StringBuilder sb, String etiqueta, String valor) {
        sb.append(String.format("  %-22s %s%n", etiqueta + ":", valor));
    }

    private static String primerosBytes(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(12, b.length); i++) sb.append(b[i] & 0xFF).append(' ');
        return sb.append(b.length > 12 ? "…" : "").toString().trim();
    }

    private void verificacion(Boolean ok, String texto) {
        lblVerificacion.setText(texto);
        if (ok == null) {
            lblVerificacion.setBackground(new Color(0xEEEEEE));
            lblVerificacion.setForeground(GRIS);
        } else if (ok) {
            lblVerificacion.setBackground(new Color(0xDFF3E2));
            lblVerificacion.setForeground(VERDE);
        } else {
            lblVerificacion.setBackground(new Color(0xFBE3E1));
            lblVerificacion.setForeground(ROJO);
        }
    }

    // =====================================================================
    //  UTILIDADES
    // =====================================================================
    private void actualizarBotones() {
        btnVerRGB.setEnabled(original != null || cifrado != null);
        btnCifrar.setEnabled(original != null);
        btnDescifrar.setEnabled(cifrado != null);
        btnExportarCif.setEnabled(cifrado != null);
        btnGuardarVista.setEnabled(cifrado != null);
        btnGuardarRecuperada.setEnabled(imgRecuperada != null);
        chkDiferencias.setEnabled(imgRecuperada != null && referenciaParaComparar() != null);
    }

    /** Ejecuta una tarea pesada sin congelar la ventana. */
    private <T> void enSegundoPlano(String mensaje, Callable<T> tarea, Consumer<T> alTerminar) {
        estado(mensaje);
        barra.setVisible(true);
        setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
        JComponent[] bloquear = {btnCifrar, btnDescifrar, btnAbrirImagen, btnAbrirCif, btnGenerarLlave, btnCargarLlaves};
        for (JComponent c : bloquear) c.setEnabled(false);
        new SwingWorker<T, Void>() {
            @Override
            protected T doInBackground() throws Exception {
                return tarea.call();
            }

            @Override
            protected void done() {
                barra.setVisible(false);
                setCursor(Cursor.getDefaultCursor());
                btnAbrirImagen.setEnabled(true);
                btnAbrirCif.setEnabled(true);
                btnGenerarLlave.setEnabled(true);
                btnCargarLlaves.setEnabled(true);
                actualizarBotones();
                try {
                    alTerminar.accept(get());
                } catch (Exception ex) {
                    Throwable c = ex.getCause() != null ? ex.getCause() : ex;
                    error("Error: " + c.getMessage());
                    estado("Ocurrió un error.");
                }
                revalidate();
            }
        }.execute();
    }

    private File elegirAbrir(String descripcion, String... extensiones) {
        JFileChooser fc = new JFileChooser(directorio);
        fc.setFileFilter(new FileNameExtensionFilter(descripcion, extensiones));
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return null;
        directorio = fc.getSelectedFile().getParentFile();
        return fc.getSelectedFile();
    }

    private File elegirGuardar(String nombreSugerido, String descripcion, String extension) {
        JFileChooser fc = new JFileChooser(directorio);
        fc.setFileFilter(new FileNameExtensionFilter(descripcion, extension));
        fc.setSelectedFile(new File(directorio, nombreSugerido));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return null;
        File f = fc.getSelectedFile();
        if (!f.getName().toLowerCase().endsWith("." + extension)) f = new File(f.getParentFile(), f.getName() + "." + extension);
        if (!confirmarSobrescribir(f)) return null;
        directorio = f.getParentFile();
        return f;
    }

    private boolean confirmarSobrescribir(File f) {
        return !f.exists() || JOptionPane.showConfirmDialog(this, "El archivo " + f.getName()
            + " ya existe. ¿Reemplazarlo?", "Confirmar", JOptionPane.YES_NO_OPTION) == JOptionPane.YES_OPTION;
    }

    private void estado(String msg) {
        lblEstado.setText(" " + msg);
    }

    private void error(String msg) {
        JOptionPane.showMessageDialog(this, msg, "Atención", JOptionPane.WARNING_MESSAGE);
    }

    private static JTextField campoMono() {
        JTextField t = new JTextField();
        t.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        return t;
    }

    private static JTextArea areaMono(int filas) {
        JTextArea t = new JTextArea(filas, 20);
        t.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        t.setLineWrap(true);
        return t;
    }

    /** Área de texto con barra de desplazamiento y alto fijo según su número de filas. */
    private static JScrollPane desplazable(JTextArea t) {
        JScrollPane sp = new JScrollPane(t, ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
            ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        int alto = t.getRows() * t.getFontMetrics(t.getFont()).getHeight() + 8;
        sp.setPreferredSize(new Dimension(60, alto));
        sp.setMinimumSize(new Dimension(60, alto));
        return sp;
    }

    private static JLabel etiquetaAyuda(String texto) {
        JLabel l = new JLabel(texto);
        l.setFont(l.getFont().deriveFont(11f));
        l.setForeground(GRIS);
        return l;
    }

    private static JPanel etiquetado(String etiqueta, JComponent c) {
        JPanel p = new JPanel(new BorderLayout(6, 0));
        p.add(new JLabel(etiqueta), BorderLayout.WEST);
        p.add(c, BorderLayout.CENTER);
        return p;
    }

    private static GridBagConstraints gbc() {
        GridBagConstraints g = new GridBagConstraints();
        g.gridx = 0;
        g.gridy = 0;
        g.weightx = 1;
        g.fill = GridBagConstraints.HORIZONTAL;
        g.insets = new Insets(2, 0, 2, 0);
        return g;
    }

    /** Panel que muestra solo uno de sus componentes (y solo ocupa el alto de ese). */
    private static final class Tarjetas extends JPanel {
        private final java.util.Map<String, JComponent> tarjetas = new java.util.LinkedHashMap<>();
        private final GridBagConstraints g = gbc();

        Tarjetas() {
            super(new GridBagLayout());
            g.insets = new Insets(0, 0, 0, 0);
        }

        void agregar(String nombre, JComponent c) {
            tarjetas.put(nombre, c);
            add(c, g);
            g.gridy++;
        }

        void mostrar(String nombre) {
            tarjetas.forEach((n, c) -> c.setVisible(n.equals(nombre)));
        }
    }

    /** Panel izquierdo: se ajusta al ancho de la ventana y solo se desplaza verticalmente. */
    private static final class PanelAjustado extends JPanel implements Scrollable {
        @Override public Dimension getPreferredScrollableViewportSize() { return getPreferredSize(); }
        @Override public int getScrollableUnitIncrement(Rectangle r, int o, int d) { return 16; }
        @Override public int getScrollableBlockIncrement(Rectangle r, int o, int d) { return r.height; }
        @Override public boolean getScrollableTracksViewportWidth() { return true; }
        @Override public boolean getScrollableTracksViewportHeight() { return false; }
    }

    /** Ayudante para armar secciones con borde y filas de ancho completo. */
    private static final class Formulario {
        final JPanel panel = new JPanel(new GridBagLayout()) {
            @Override
            public Dimension getMaximumSize() {
                return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
            }
        };
        private final GridBagConstraints g = gbc();

        Formulario(String titulo) {
            panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createTitledBorder(titulo), BorderFactory.createEmptyBorder(2, 6, 6, 6)));
            panel.setAlignmentX(Component.LEFT_ALIGNMENT);
            g.insets = new Insets(3, 0, 3, 0);
        }

        void fila(JComponent... cs) {
            JComponent c = cs[0];
            if (cs.length > 1) {
                c = new JPanel(new GridLayout(1, cs.length, 6, 0));
                for (JComponent x : cs) c.add(x);
            }
            panel.add(c, g);
            g.gridy++;
        }

        void campo(String etiqueta, JComponent c) {
            fila(etiquetado(etiqueta, c));
        }
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) { }
        SwingUtilities.invokeLater(() -> new VentanaPrincipal().setVisible(true));
    }
}
