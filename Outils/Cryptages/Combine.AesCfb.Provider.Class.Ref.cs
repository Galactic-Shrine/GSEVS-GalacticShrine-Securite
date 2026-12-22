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
   *   [FR] Provider AES-256-CFB combinant clé API et mot de passe (PBKDF2).  
   *   [EN] AES-256-CFB provider combining API key and password (PBKDF2).
   * </summary>
   **/
	internal sealed class CombineAesCfbProvider : CryptageInterface {

		/**
     * <summary>
     *   [FR] Identifiant binaire du provider (non stocké actuellement dans l’index).  
     *   [EN] Binary provider identifier (currently not stored in the index).
     * </summary>
     **/
		public byte Id => 12;

		/**
     * <summary>
     *   [FR] Type logique de chiffrement : <see cref="CryptageType.Combine"/>.  
     *   [EN] Logical encryption type: <see cref="CryptageType.Combine"/>.
     * </summary>
     **/
		public CryptageType Type => CryptageType.Combine;

		/**
     * <summary>
     *   [FR] Nom convivial du provider.  
     *   [EN] Human-friendly provider name.
     * </summary>
     **/
		public string Nom => "AES-256-CFB (Combine CleApi+MotDePasse)";

		/**
		 * <summary>
		 *   [FR] Taille des différents composants (en octets).  
		 *   [EN] Size of various components (in bytes).
		 * </summary>
		 **/
		private const int TailleSel   = 16;

		/**
		 * <summary>
		 *   [FR] Taille des différents composants (en octets).  
		 *   [EN] Size of various components (in bytes).
		 * </summary>
		 **/
		private const int TailleVecteurInitialisation = 16;

		/**
		 * <summary>
		 *   [FR] Nombre d’itérations pour PBKDF2.  
		 *   [EN] Number of iterations for PBKDF2.
		 * </summary>
		 **/
		private const int NombreIterations = 100_000;

		/**
		 * <summary>
		 *   [FR] Chiffre un bloc de données avec la clé combinée fournie.  
		 *   [EN] Encrypts a data block with the provided combined key.
		 * </summary>
		 * <param name="Donnees">
		 *   [FR] Données en clair à chiffrer.  
		 *   [EN] Plain data to encrypt.
		 * </param>
		 * <param name="Cle">
		 *   [FR] Matériau de clé combiné (clé API + mot de passe).  
		 *   [EN] Combined key material (API key + password).
		 * </param>
		 * <returns>
		 *   [FR] Bloc chiffré au format <c>[SALT][IV][CIPHER]</c>.  
		 *   [EN] Encrypted blob in <c>[SALT][IV][CIPHER]</c> format.
		 * </returns>
		 **/
		public byte[] Chiffrer(ReadOnlySpan<byte> Donnees, ReadOnlySpan<byte> Cle) {

			if(Cle.IsEmpty)
				throw new GsArgumentException(
					Message: "La clé combinée ne peut pas être vide pour Combine (AesCfb). " +
									 "/ Combined key cannot be empty for Combine (AesCfb).",
					Parametre: nameof(Cle)
				);

			if(Donnees.IsEmpty)
				return [];

			byte[] Secret = Cle.ToArray();
			byte[] DonneesEnClair = Donnees.ToArray();

			byte[] Sel = new byte[TailleSel];
			RandomNumberGenerator.Fill(data: Sel);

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
				Message: "Impossible d’instancier AES pour AesCfb (Combine). / Unable to create AES for AesCfb (Combine)."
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
		 *   [FR] Chiffre un bloc de données avec la clé combinée fournie.  
		 *   [EN] Encrypts a data block with the provided combined key.
		 * </summary>
		 * <param name="Donnees">
		 *   [FR] Données en clair à chiffrer.  
		 *   [EN] Plain data to encrypt.
		 * </param>
		 * <param name="Cle">
		 *   [FR] Matériau de clé combiné (clé API + mot de passe).  
		 *   [EN] Combined key material (API key + password).
		 * </param>
		 * <returns>
		 *   [FR] Bloc chiffré au format <c>[SALT][IV][CIPHER]</c>.  
		 *   [EN] Encrypted blob in <c>[SALT][IV][CIPHER]</c> format.
		 * </returns>
		 **/
		public byte[] Dechiffrer(ReadOnlySpan<byte> Bloc, ReadOnlySpan<byte> Cle) {

			if(Cle.IsEmpty)
				throw new GsArgumentException(
					Message: "La clé combinée ne peut pas être vide pour Combine (AesCfb). " +
									 "/ Combined key cannot be empty for Combine (AesCfb).",
					Parametre: nameof(Cle)
				);

			if(Bloc.IsEmpty)
				return [];

			if(Bloc.Length <= TailleSel + TailleVecteurInitialisation)
				throw new GsFormatException(
					Message: "Bloc chiffré Combine AesCfb invalide (taille trop petite). " +
									 "/ Invalid Combine AesCfb encrypted block (too small).");

			byte[] BlocTampon = Bloc.ToArray();
			byte[] Secret = Cle.ToArray();

			int Decalage = 0;

			byte[] Sel = new byte[TailleSel];
			Buffer.BlockCopy(src: BlocTampon, srcOffset: Decalage, dst: Sel, dstOffset: 0, count: TailleSel);
			Decalage += TailleSel;

			byte[] VecteurInitialisation = new byte[TailleVecteurInitialisation];
			Buffer.BlockCopy(
				src: BlocTampon,
				srcOffset: Decalage,
				dst: VecteurInitialisation,
				dstOffset: 0,
				count: TailleVecteurInitialisation
			);
			Decalage += TailleVecteurInitialisation;

			int LongueurTexteChiffre = BlocTampon.Length - Decalage;
			byte[] TexteChiffre = new byte[LongueurTexteChiffre];

			Buffer.BlockCopy(
				src: BlocTampon,
				srcOffset: Decalage,
				dst: TexteChiffre,
				dstOffset: 0,
				count: LongueurTexteChiffre
			);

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
					Message: "Impossible d’instancier AES pour AesCfb (Combine). / Unable to create AES for AesCfb (Combine)."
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
					Message: "Le déchiffrement AES-CFB (Combine) a échoué (données invalides ou clé combinée incorrecte). " +
									 "/ AES-CFB (Combine) decryption failed (invalid data or wrong combined key).");
			}
		}
	}
}
