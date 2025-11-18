package messages

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/oiweiwei/gokrb5.fork/v9/credentials"
	krb5crypto "github.com/oiweiwei/gokrb5.fork/v9/crypto"
	"github.com/oiweiwei/gokrb5.fork/v9/crypto/etype"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/patype"
	"github.com/oiweiwei/gokrb5.fork/v9/types"
	"math"
	"math/big"
	"time"
)

var (
	oidSHA1                 = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSignatureSHA1WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}

	oidCMSContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidCMSMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidCMSRequesterName = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 2, 1}
	oidContentType      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

	oidDHKeyAgreement = asn1.ObjectIdentifier{1, 2, 840, 10046, 2, 1}

	oidPKINIT          = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 1}
	oidPKINITDHKeyData = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 2}
)

type IssuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type CMSAttribute struct {
	Type   asn1.ObjectIdentifier
	Values []any `asn1:"set"`
}

type SignerInfo struct {
	Version         int
	SID             IssuerAndSerial
	DigestAlgorithm pkix.AlgorithmIdentifier

	SignedAttributes   []CMSAttribute `asn1:"tag:0,set"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.RawValue

	UnsignedAttributes []CMSAttribute `asn1:"tag:1,optional,set"`
}

type EncapsulatedContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     []byte `asn1:"tag:0,explicit,optional"`
}

type ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     SignedData `asn1:"tag:0,explicit,optional"`
}

type ContentInfoDecode struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type SignedData struct {
	Version                 int
	DigestAlgorithms        []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapsulatedContentInfo EncapsulatedContentInfo
	Certificates            []asn1.RawValue `asn1:"tag:0,optional"`
	CRLs                    []asn1.RawValue `asn1:"tag:1,optional"`
	SignerInfos             []SignerInfo    `asn1:"set"`
}

type SignedDataDecode struct {
	Version                 int
	DigestAlgorithms        []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapsulatedContentInfo EncapsulatedContentInfo
	//Certificates            asn1.RawValue `asn1:"tag:0,optional"`
	//CRLs                    asn1.RawValue `asn1:"tag:1,optional"`
	//SignerInfos             []SignerInfo  `asn1:"set"`
}

type PKAuthenticator struct {
	CUsec      int       `asn1:"explicit,tag:0"`
	CTime      time.Time `asn1:"explicit,tag:1,generalized"`
	Nonce      int       `asn1:"explicit,tag:2"`
	PAChecksum []byte    `asn1:"explicit,tag:3,optional"`
}

type ValidationParams struct {
	Seed        []byte
	PGenCounter int
}

type DomainParameters struct {
	P                *big.Int
	G                *big.Int
	Q                int64
	J                int64             `asn1:"optional"`
	ValidationParams *ValidationParams `asn1:"optional"`
}

type SubjectPublicKeyInfo struct { //https://tools.ietf.org/html/rfc5280#page-17
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type AuthPack struct {
	PKAuthenticator   PKAuthenticator      `asn1:"explicit,tag:0"`
	ClientPublicValue SubjectPublicKeyInfo `asn1:"optional,explicit,tag:1"`
	SupportedCMSTypes []pkix.Extension     `asn1:"optional,explicit,tag:2"`
	ClientDHNonce     []byte               `asn1:"optional,explicit,tag:3"`
}

type PAPKAsReq struct {
	SignedAuthPack []byte `asn1:"tag:0"`
}

type DHRepInfo struct {
	DHSignedData  []byte `asn1:"tag:0"`
	ServerDHNonce []byte `asn1:"explicit,tag:1,optional"`
}

type KDCDHKeyInfo struct {
	SubjectPublicKey asn1.BitString `asn1:"explicit,tag:0"`
	Nonce            int            `asn1:"explicit,tag:1"`
	DHKeyExpiration  time.Time      `asn1:"generalized,explicit,tag:2,optional"`
}

type PAPKAsRep struct {
	Body asn1.RawValue `asn1:"set"`
}

func BuildPKInitASReq(asReq ASReq, pkInit *credentials.PKInitCredentials) (ASReq, error) {

	asReqBytes, err := asReq.ReqBody.Marshal()
	asReqHasher := crypto.SHA1.New()
	asReqHasher.Write(asReqBytes)
	asReqHash := asReqHasher.Sum(nil)

	nonce, err := rand.Int(rand.Reader, big.NewInt(math.MaxInt32))

	pkAuthenticator := PKAuthenticator{
		CUsec:      time.Now().Nanosecond() / 1000,
		CTime:      time.Now().UTC(),
		Nonce:      int(nonce.Int64()),
		PAChecksum: asReqHash,
	}

	dhParams := DomainParameters{
		P: pkInit.DHKey.P(),
		G: pkInit.DHKey.G(),
		Q: 0,
	}

	dhParamsBytes, err := asn1.Marshal(dhParams)

	if err != nil {
		return asReq, errors.New("pkinit: could not marshal DHParams")
	}

	pkInit.DHNonce, err = rand.Int(rand.Reader, big.NewInt(math.MaxInt32))
	if err != nil {
		return asReq, errors.New("pkinit: error generating random nonce")
	}

	dhPubInt := new(big.Int)
	dhPubInt.SetBytes(pkInit.DHKey.PublicKey())
	pubKeyASN1Bytes, err := asn1.MarshalWithParams(dhPubInt, "int")
	if err != nil {
		return asReq, errors.New("pkinit: error marshalling DH public key")
	}

	authPack := AuthPack{
		PKAuthenticator: pkAuthenticator,
		ClientPublicValue: SubjectPublicKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm:  oidDHKeyAgreement,
				Parameters: asn1.RawValue{FullBytes: dhParamsBytes},
			},
			PublicKey: asn1.BitString{
				Bytes:     pubKeyASN1Bytes,
				BitLength: 8 * len(dhPubInt.Bytes()),
			},
		},
		SupportedCMSTypes: nil,
		ClientDHNonce:     pkInit.DHNonce.Bytes(),
	}

	authPackBytes, err := asn1.Marshal(authPack)
	if err != nil {
		return asReq, errors.New("pkinit: error marshalling authpack")
	}

	digestAlg := pkix.AlgorithmIdentifier{
		Algorithm: oidSHA1,
	}
	sigAlg := pkix.AlgorithmIdentifier{
		Algorithm: oidSignatureSHA1WithRSA,
	}

	authPackSignHasher := crypto.SHA1.New()
	authPackSignHasher.Write(authPackBytes)
	authPackHash := authPackSignHasher.Sum(nil)

	authPackHashAny := make([]interface{}, 1)
	authPackHashAny[0] = authPackHash

	pkInitAny := make([]interface{}, 1)
	pkInitAny[0] = oidPKINIT

	signedAttribs := []CMSAttribute{
		{
			Type:   oidCMSContentType,
			Values: pkInitAny,
		},
		{
			Type:   oidCMSMessageDigest,
			Values: authPackHashAny,
		},
	}

	signedAttribsBytes, err := asn1.MarshalWithParams(signedAttribs, "set")

	signedAttribsHasher := crypto.SHA1.New()
	signedAttribsHasher.Write(signedAttribsBytes)
	signedAttribsHash := signedAttribsHasher.Sum(nil)

	signedAttributesSignature, err := rsa.SignPKCS1v15(nil, pkInit.PrivateKey, crypto.SHA1, signedAttribsHash[:])
	if err != nil {
		return asReq, errors.New("pkinit: error signing CMS attributes")
	}

	signerInfo := SignerInfo{
		Version: 1,
		SID: IssuerAndSerial{
			Issuer: asn1.RawValue{FullBytes: pkInit.Certificate.RawIssuer},
			Serial: pkInit.Certificate.SerialNumber,
		},
		DigestAlgorithm:    digestAlg,
		SignedAttributes:   signedAttribs,
		SignatureAlgorithm: sigAlg,
		Signature:          asn1.RawValue{Bytes: signedAttributesSignature, Tag: 4},
	}

	encapsulatedContentInfo := EncapsulatedContentInfo{
		ContentType: oidPKINIT,
		Content:     authPackBytes,
	}

	signedData := SignedData{
		Version:                 3,
		DigestAlgorithms:        []pkix.AlgorithmIdentifier{digestAlg},
		EncapsulatedContentInfo: encapsulatedContentInfo,
		Certificates:            []asn1.RawValue{{FullBytes: pkInit.Certificate.Raw}},
		SignerInfos:             []SignerInfo{signerInfo},
	}

	contentInfo := ContentInfo{
		ContentType: oidSignedData, //"signed_data"
		Content:     signedData,
	}

	signedAuthpack, err := asn1.Marshal(contentInfo)
	if err != nil {
		return asReq, errors.New("pkinit: error marshalling signedAuthpack")
	}

	paDataPAC := types.PAData{
		PADataType:  128,                                              // PA_PAC_REQUEST
		PADataValue: []byte{0x30, 0x05, 0xA0, 0x03, 0x01, 0x01, 0xFF}, //Instead of creating a struct which is always going to be true, bypass golang's asn1 encoder mess to place the bytes in directly
	}

	paPKAsReq := PAPKAsReq{
		SignedAuthPack: signedAuthpack,
	}
	paPKAsReqBytes, err := asn1.Marshal(paPKAsReq)
	if err != nil {
		return asReq, errors.New("pkinit: error marshalling paPKAsReq")
	}

	paDataPK := types.PAData{
		PADataType:  16, //PA_PK_AS_REQ
		PADataValue: paPKAsReqBytes,
	}

	asReq.PAData = append(asReq.PAData, paDataPAC)
	asReq.PAData = append(asReq.PAData, paDataPK)

	return asReq, nil
}

func GetKeyFromPas(c *credentials.PKInitCredentials, eti int32, pas types.PADataSequence) (types.EncryptionKey, etype.EType, error) {
	var key types.EncryptionKey
	et, err := krb5crypto.GetEtype(eti)
	if err != nil {
		return key, et, fmt.Errorf("error getting encryption type: %v", err)
	}

	for _, pa := range pas {
		switch pa.PADataType {
		case patype.PA_PK_AS_REP:
			var paPKAsRepChoice asn1.RawValue
			_, err := asn1.Unmarshal(pa.PADataValue, &paPKAsRepChoice)
			if err != nil {
				return key, et, fmt.Errorf("error unmarshaling PA Data to PA-PK-AS-REP: %v", err)
			}

			var dhRepInfo DHRepInfo

			switch paPKAsRepChoice.Tag {
			case 0:
				_, err = asn1.Unmarshal(paPKAsRepChoice.Bytes, &dhRepInfo)
				if err != nil {
					return key, et, fmt.Errorf("error unmarshaling paPKAsRepChoice to DHRepInfo: %v", err)
				}
			default:
				return key, et, fmt.Errorf("error unmarshaling paPKAsRepChoice to DHRepInfo: invalid tag")
			}

			var asRepContentInfo ContentInfoDecode
			_, err = asn1.Unmarshal(dhRepInfo.DHSignedData, &asRepContentInfo)
			if err != nil {
				return key, et, fmt.Errorf("error unmarshaling DHSignedInfo to ContentInfo: %v", err)
			}

			var signedData SignedDataDecode
			_, err = asn1.Unmarshal(asRepContentInfo.Content.Bytes, &signedData)
			if err != nil {
				return key, et, fmt.Errorf("error unmarshaling DHSignedInfo to ContentInfo: %v", err)
			}

			if !signedData.EncapsulatedContentInfo.ContentType.Equal(oidPKINITDHKeyData) {
				return key, et, fmt.Errorf("unexpected contentType in reply %v", signedData.EncapsulatedContentInfo.ContentType)
			}

			var dhKeyInfo KDCDHKeyInfo
			_, err = asn1.Unmarshal(signedData.EncapsulatedContentInfo.Content, &dhKeyInfo)
			if err != nil {
				return key, et, fmt.Errorf("error unmarshaling EncapsulatedContentInfo content to KDCDHKeyInfo: %v", err)
			}

			pubKey := new(big.Int).SetBytes(dhKeyInfo.SubjectPublicKey.Bytes[7:])

			sharedKey, err := c.DHKey.Exchange(pubKey)
			if err != nil {
				return key, et, fmt.Errorf("error exchanging DH keys: %v", err)
			}
			fullKey := append(sharedKey.Bytes(), c.DHNonce.Bytes()...)
			fullKey = append(fullKey, dhRepInfo.ServerDHNonce...)

			switch eti {
			case 18:
				fullKey = truncateKey(fullKey, 32)
			case 17:
				fullKey = truncateKey(fullKey, 16)
			}

			key = types.EncryptionKey{
				KeyType:  eti,
				KeyValue: fullKey,
			}

			return key, et, nil

		}
	}
	return key, et, fmt.Errorf("could not find PA-PK-AS-REP in PA data")
}

func truncateKey(v []byte, s int) []byte {
	var output []byte
	var i = uint8(0)
	for len(output) < s {
		hasher := crypto.SHA1.New()
		binary.Write(hasher, binary.LittleEndian, i)
		hasher.Write(v)

		currentDigest := hasher.Sum(nil)

		if len(output)+len(currentDigest) > s {
			output = append(output, currentDigest[:s-len(output)]...)
			break
		}

		output = append(output, currentDigest...)
		i += 1
	}

	return output
}
