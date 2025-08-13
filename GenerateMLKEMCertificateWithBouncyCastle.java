import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIHeader;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.crmf.CertReqMessages;
import org.bouncycastle.asn1.crmf.CertRequest;
import org.bouncycastle.asn1.crmf.CertTemplateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.cert.crmf.CertificateRequestMessageBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessageBuilder;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessageBuilder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.UUID;

public class GenerateMLKEMCertificateWithBouncyCastle {
    public static void main(String[] args) {
        try {
            // Add Bouncy Castle as a security provider
            Security.addProvider(new BouncyCastleProvider());

            // Step 1: Generate ML-KEM key pair
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("ML-KEM-512", "BC");
            KeyPair mlKemKeyPair = keyGen.generateKeyPair();

            // Step 2: Create a CRMF request for ML-KEM
            BigInteger certReqId = BigInteger.valueOf(1);
            X500Name issuerDN = new X500Name("CN=ManagementCA");
            X500Name subjectDN = new X500Name("CN=cmpencert");
            byte[] senderNonce = UUID.randomUUID().toString().getBytes();
            byte[] transactionId = UUID.randomUUID().toString().getBytes();

            CertificateRequestMessageBuilder msgBuilder = new JcaCertificateRequestMessageBuilder(certReqId);
            msgBuilder.setIssuer(issuerDN);
            msgBuilder.setSubject(subjectDN);

            // Add ML-KEM public key
            byte[] publicKeyBytes = mlKemKeyPair.getPublic().getEncoded();
            ByteArrayInputStream bIn = new ByteArrayInputStream(publicKeyBytes);
            ASN1InputStream dIn = new ASN1InputStream(bIn);
            SubjectPublicKeyInfo keyInfo = new SubjectPublicKeyInfo((ASN1Sequence) dIn.readObject());
            dIn.close();
            msgBuilder.setPublicKey(keyInfo);

            // Set Proof-of-Possession (signature-based)
            ContentSigner popSigner = new JcaContentSignerBuilder("SHA256withECDSA")
                .setProvider("BC")
                .build(mlKemKeyPair.getPrivate());
            msgBuilder.setProofOfPossessionSigningKeySigner(popSigner);

            // Build CRMF message
            CertificateRequestMessage msg = msgBuilder.build();
            CertReqMessages certReqMsgs = new CertReqMessages(msg.toASN1Structure());
            PKIBody pkiBody = new PKIBody(PKIBody.TYPE_INIT_REQ, certReqMsgs);

            // Step 3: Create protected CMP message
            GeneralName sender = new GeneralName(subjectDN);
            GeneralName recipient = new GeneralName(issuerDN);
            ProtectedPKIMessageBuilder pkiBuilder = new ProtectedPKIMessageBuilder(sender, recipient);
            pkiBuilder.setMessageTime(new Date());
            pkiBuilder.setSenderNonce(senderNonce);
            pkiBuilder.setTransactionID(transactionId);
            pkiBuilder.setSenderKID("KeyID".getBytes());
            pkiBuilder.setBody(pkiBody);

            ContentSigner msgSigner = new JcaContentSignerBuilder("SHA256withECDSA")
                .setProvider("BC")
                .build(mlKemKeyPair.getPrivate());
            ProtectedPKIMessage pkiMessage = pkiBuilder.build(msgSigner);

            // Step 4: Send CMP request to EJBCA
            byte[] cmpRequest = pkiMessage.getEncoded();
            String cmpUrl = "http://localhost:8080/ejbca/publicweb/cmp/cmp";
            HttpURLConnection conn = (HttpURLConnection) new URL(cmpUrl).openConnection();
            conn.setDoOutput(true);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/pkixcmp");

            try (OutputStream os = conn.getOutputStream()) {
                os.write(cmpRequest);
                os.flush();
            }

            // Step 5: Process response
            int responseCode = conn.getResponseCode();
            if (responseCode == 200) {
                byte[] responseBytes;
                try (InputStream is = conn.getInputStream()) {
                    responseBytes = is.readAllBytes();
                }

                // Parse response (simplified; assumes certificate response)
                PKIMessage response = PKIMessage.getInstance(responseBytes);
                if (response.getBody().getType() == PKIBody.TYPE_INIT_REP) {
                    // Extract certificate (requires additional parsing logic)
                    System.out.println("Certificate issued successfully");
                    // Note: Extract X509Certificate from response.getBody() as needed
                } else {
                    System.err.println("Unexpected response type: " + response.getBody().getType());
                }
            } else {
                System.err.println("CMP request failed with HTTP code: " + responseCode);
            }

        } catch (Exception e) {
            e.printStackTrace();
            System.err.println("Error creating ML-KEM certificate: " + e.getMessage());
        }
    }
}