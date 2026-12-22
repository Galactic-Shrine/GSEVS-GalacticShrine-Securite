/**
 * Copyright © 2017-2026, Galactic-Shrine - All Rights Reserved.
 * Copyright © 2017-2026, Galactic-Shrine - Tous droits réservés.
 * 
 * Mozilla Public License 2.0 / Licence Publique Mozilla 2.0
 *
 * This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
 * If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Modifications to this file must be shared under the same Mozilla Public License, v. 2.0.
 *
 * Cette Forme de Code Source est soumise aux termes de la Licence Publique Mozilla, version 2.0.
 * Si une copie de la MPL ne vous a pas été distribuée avec ce fichier, vous pouvez en obtenir une à l'adresse suivante : https://mozilla.org/MPL/2.0/.
 * Les modifications apportées à ce fichier doivent être partagées sous la même Licence Publique Mozilla, v. 2.0.
 **/

using System;
using System.IO;
using System.Security.Cryptography;
using GalacticShrine.Enumeration.Securite;
using GalacticShrine.Exceptions;
using GalacticShrine.Interface.Securite;

namespace GalacticShrine.Outils.Cryptages {

	/**
   * <summary>
   *   [FR] Provider AES-256-CFB basé sur un mot de passe (PBKDF2).  
   *   [EN] AES-256-CFB provider based on a password (PBKDF2).
   * </summary>
   **/
	internal sealed class MotDePasseAesCfbProvider : CryptageInterface {

		/**
     * <summary>
     *   [FR] Identifiant binaire du provider (non stocké actuellement dans l’index).  
     *   [EN] Binary provider identifier (currently not stored in the index).
     * </summary>
     **/
		public byte Id => 11;

		/**
     * <summary>
     *   [FR] Type logique de chiffrement : <see cref="CryptageType.MotDePasse"/>.  
     *   [EN] Logical encryption type: <see cref="CryptageType.MotDePasse"/>.
     * </summary>
     **/
		public CryptageType Type => CryptageType.MotDePasse;

		/**
     * <summary>
     *   [FR] Nom convivial du provider.  
     *   [EN] Human-friendly provider name.
     * </summary>
     **/
		public string Nom => "AES-256-CFB (MotDePasse, PBKDF2)";

		/**
		 * <summary>
		 *   [FR] Constantes internes.  
		 *   [EN] Internal constants.
		 * </summary>
		 **/
		private const int TailleSel = 16;

		/**
		 * <summary>
		 *   [FR] Taille du nonce (IV) pour AES-GCM.  
		 *   [EN] Nonce (IV) size for AES-GCM.
		 * </summary>
		 **/
		private const int TailleVecteurInitialisation  = 16;

		/**
		 * <summary>
		 *   [FR] Nombre d’itérations pour PBKDF2.  
		 *   [EN] Number of iterations for PBKDF2.
		 * </summary>
		 **/
		private const int NombreIterations = 100_000;

		/**
		 * <summary>
		 *   [FR] Chiffre <paramref name="Donnees"/> avec la clé <paramref name="Cle"/>.  
		 *        Retourne le bloc chiffré au format <c>[SALT][IV][CIPHER]</c>.  
		 *   [EN] Encrypts <paramref name="Donnees"/> with the key <paramref name="Cle"/>.  
		 *        Returns the encrypted blob in <c>[SALT][IV][CIPHER]</c> format.
		 * </summary>
		 * <param name="Donnees">
		 *	 [FR] Données en clair à chiffrer.
		 *	 [EN] Plain data to encrypt.
		 * </param>
		 * <param name="Cle">
		 *	 [FR] Clé de chiffrement (mot de passe).
		 *	 [EN] Encryption key (password).
		 * </param>
		 **/
		public byte[] Chiffrer(ReadOnlySpan<byte> Donnees, ReadOnlySpan<byte> Cle) {

			if(Cle.IsEmpty)
				throw new GsArgumentException(
					Message: "La clé/mot de passe ne peut pas être vide pour MotDePasse (AesCfb). " +
									 "/ Password cannot be empty for MotDePasse (AesCfb).",
					Parametre: nameof(Cle)
				);

			if(Donnees.IsEmpty)
				return [];

			byte[] Secret = Cle.ToArray();
			byte[] DonneesEnClair = Donnees.ToArray();

			// Sel aléatoire
			byte[] Sel = new byte[TailleSel];
			RandomNumberGenerator.Fill(data: Sel);

			// Clé dérivée
			byte[] CleSymetrique;
#if NET10_0_OR_GREATER
			CleSymetrique = Rfc2898DeriveBytes.Pbkdf2(
				password: Secret,
				salt: Sel,
				iterations: NombreIterations,
				hashAlgorithm: HashAlgorithmName.SHA256,
				outputLength: 32
			);
#else
			using(Rfc2898DeriveBytes Deriveur = new(
				password: Secret,
				salt: Sel,
				iterations: NombreIterations,
				hashAlgorithm: HashAlgorithmName.SHA256
			)) {
				CleSymetrique = Deriveur.GetBytes(32);
			}
#endif

			using Aes Algorithme = Aes.Create() ?? throw new GsOperationNonValideException(
				Message: "Impossible d’instancier AES pour AesCfb (MotDePasse). / Unable to create AES for AesCfb (MotDePasse)."
			);

			Algorithme.KeySize = 256;
			Algorithme.Mode = CipherMode.CFB;
			Algorithme.FeedbackSize = 128;
			Algorithme.Padding = PaddingMode.PKCS7;
			Algorithme.Key = CleSymetrique;
			Algorithme.GenerateIV();

			byte[] VecteurInitialisation = Algorithme.IV;

			using ICryptoTransform Chiffreur = Algorithme.CreateEncryptor();
			using MemoryStream FluxSortie = new();
			using CryptoStream FluxCrypto = new(stream: FluxSortie, transform: Chiffreur, mode: CryptoStreamMode.Write);

			FluxCrypto.Write(buffer: DonneesEnClair, offset: 0, count: DonneesEnClair.Length);
			FluxCrypto.FlushFinalBlock();

			byte[] TexteChiffre = FluxSortie.ToArray();

			// Bloc final : [ Sel | IV | Cipher ]
			byte[] Bloc = new byte[TailleSel + TailleVecteurInitialisation + TexteChiffre.Length];

			int Decalage = 0;
			Buffer.BlockCopy(src: Sel, srcOffset: 0, dst: Bloc, dstOffset: Decalage, count: TailleSel);
			Decalage += TailleSel;

			Buffer.BlockCopy(
				src: VecteurInitialisation,
				srcOffset: 0,
				dst: Bloc,
				dstOffset: Decalage,
				count: TailleVecteurInitialisation
			);
			Decalage += TailleVecteurInitialisation;

			Buffer.BlockCopy(
				src: TexteChiffre,
				srcOffset: 0,
				dst: Bloc,
				dstOffset: Decalage,
				count: TexteChiffre.Length
			);

			return Bloc;
		}

		/**
		 * <summary>
		 *   [FR] Déchiffre <paramref name="Bloc"/> avec la clé <paramref name="Cle"/>.  
		 *        Retourne les données en clair.  
		 *   [EN] Decrypts <paramref name="Bloc"/> with the key <paramref name="Cle"/>.  
		 *        Returns the plain data.
		 * </summary>
		 * <param name="Bloc">
		 *	 [FR] Bloc chiffré au format <c>[SALT][IV][CIPHER]</c>.
		 *	 [EN] Encrypted blob in <c>[SALT][IV][CIPHER]</c> format.
		 * </param>
		 * <param name="Cle">
		 *	 [FR] Clé de chiffrement (mot de passe).
		 *	 [EN] Encryption key (password).
		 * </param>
		 **/
		public byte[] Dechiffrer(ReadOnlySpan<byte> Bloc, ReadOnlySpan<byte> Cle) {

			if(Cle.IsEmpty)
				throw new GsArgumentException(
					Message: "La clé/mot de passe ne peut pas être vide pour MotDePasse (AesCfb). " +
									 "/ Password cannot be empty for MotDePasse (AesCfb).",
					Parametre: nameof(Cle)
				);

			if(Bloc.IsEmpty)
				return [];

			if(Bloc.Length <= TailleSel + TailleVecteurInitialisation)
				throw new GsFormatException(
					Message: "Bloc chiffré MotDePasse AesCfb invalide (taille trop petite). " +
									 "/ Invalid MotDePasse AesCfb encrypted block (too small).");

			byte[] BlocTampon = Bloc.ToArray();
			byte[] Secret = Cle.ToArray();

			int Decalage = 0;

			// Sel
			byte[] Sel = new byte[TailleSel];
			Buffer.BlockCopy(src: BlocTampon, srcOffset: Decalage, dst: Sel, dstOffset: 0, count: TailleSel);
			Decalage += TailleSel;

			// IV
			byte[] VecteurInitialisation = new byte[TailleVecteurInitialisation];
			Buffer.BlockCopy(
				src: BlocTampon,
				srcOffset: Decalage,
				dst: VecteurInitialisation,
				dstOffset: 0,
				count: TailleVecteurInitialisation
			);
			Decalage += TailleVecteurInitialisation;

			// Cipher
			int LongueurTexteChiffre = BlocTampon.Length - Decalage;
			byte[] TexteChiffre = new byte[LongueurTexteChiffre];

			Buffer.BlockCopy(
				src: BlocTampon,
				srcOffset: Decalage,
				dst: TexteChiffre,
				dstOffset: 0,
				count: LongueurTexteChiffre
			);

			// Re-dérive la clé
			byte[] CleSymetrique;
#if NET10_0_OR_GREATER
			CleSymetrique = Rfc2898DeriveBytes.Pbkdf2(
				password: Secret,
				salt: Sel,
				iterations: NombreIterations,
				hashAlgorithm: HashAlgorithmName.SHA256,
				outputLength: 32
			);
#else
			using(Rfc2898DeriveBytes Deriveur = new(
				password: Secret,
				salt: Sel,
				iterations: NombreIterations,
				hashAlgorithm: HashAlgorithmName.SHA256
			)) {
				CleSymetrique = Deriveur.GetBytes(32);
			}
#endif

			try {

				using Aes Algorithme = Aes.Create() ?? throw new GsOperationNonValideException(
					Message: "Impossible d’instancier AES pour AesCfb (MotDePasse). / Unable to create AES for AesCfb (MotDePasse)."
				);

				Algorithme.KeySize = 256;
				Algorithme.Mode = CipherMode.CFB;
				Algorithme.FeedbackSize = 128;
				Algorithme.Padding = PaddingMode.PKCS7;
				Algorithme.Key = CleSymetrique;
				Algorithme.IV = VecteurInitialisation;

				using ICryptoTransform Dechiffreur = Algorithme.CreateDecryptor();
				using MemoryStream FluxEntree = new(buffer: TexteChiffre);
				using CryptoStream FluxCrypto = new(stream: FluxEntree, transform: Dechiffreur, mode: CryptoStreamMode.Read);
				using MemoryStream FluxSortie = new();

				FluxCrypto.CopyTo(destination: FluxSortie);
				return FluxSortie.ToArray();
			}
			catch(CryptographicException) {

				throw new GsValidationException(
					Message: "Le déchiffrement AES-CFB (MotDePasse) a échoué (données invalides ou clé incorrecte). " +
									 "/ AES-CFB (MotDePasse) decryption failed (invalid data or wrong key).");
			}
		}
	}
}
