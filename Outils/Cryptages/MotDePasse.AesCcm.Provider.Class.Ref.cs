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
using System.Security.Cryptography;
using GalacticShrine.Enumeration.Securite;
using GalacticShrine.Exceptions;
using GalacticShrine.Interface.Securite;

namespace GalacticShrine.Outils.Cryptages {

	/**
   * <summary>
   *   [FR] Provider AES-256-CCM basé sur un mot de passe (PBKDF2).  
   *   [EN] AES-256-CCM provider based on a password (PBKDF2).
   * </summary>
   **/
	internal sealed class MotDePasseAesCcmProvider : CryptageInterface {

		/**
     * <summary>
     *   [FR] Identifiant binaire du provider (non stocké actuellement dans l’index).  
     *   [EN] Binary provider identifier (currently not stored in the index).
     * </summary>
     **/
		public byte Id => 5;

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
		public string Nom => "AES-256-CCM (MotDePasse, PBKDF2)";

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
		private const int TailleNonce = 12;

		/**
		 * <summary>
		 *   [FR] Taille du tag d’authentification pour AES-GCM.  
		 *   [EN] Authentication tag size for AES-GCM.
		 * </summary>
		 **/
		private const int TailleTag = 16;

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
		 *        Retourne un bloc unique prêt à stocker (incluant sel/nonce/tag).  
		 *   [EN] Encrypts <paramref name="Donnees"/> with the key <paramref name="Cle"/>.  
		 *        Returns a single blob ready to store (including salt/nonce/tag).
		 * </summary>
		 * <param name="Donnees">
		 *	 [FR] Données à chiffrer.
		 *	 [EN] Data to encrypt.
		 * </param>
		 * <param name="Cle">
		 *	 [FR] Clé de chiffrement (mot de passe).
		 *	 [EN] Encryption key (password).
		 * </param>
		 **/
		public byte[] Chiffrer(ReadOnlySpan<byte> Donnees, ReadOnlySpan<byte> Cle) {

			if(Cle.IsEmpty)
				throw new GsArgumentException(
					Message: "La clé/mot de passe ne peut pas être vide pour MotDePasse (AesCcm). " +
									 "/ Password cannot be empty for MotDePasse (AesCcm).",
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

			byte[] Nonce = new byte[TailleNonce];
			RandomNumberGenerator.Fill(data: Nonce);

			byte[] TexteChiffre = new byte[DonneesEnClair.Length];
			byte[] TagAuthentification = new byte[TailleTag];

			using(AesCcm Aes = new(key: CleSymetrique)) {

				Aes.Encrypt(
					nonce: Nonce,
					plaintext: DonneesEnClair,
					ciphertext: TexteChiffre,
					tag: TagAuthentification
				);
			}

			byte[] Bloc = new byte[TailleSel + TailleNonce + TexteChiffre.Length + TailleTag];

			int Decalage = 0;
			Buffer.BlockCopy(src: Sel, srcOffset: 0, dst: Bloc, dstOffset: Decalage, count: TailleSel);
			Decalage += TailleSel;

			Buffer.BlockCopy(src: Nonce, srcOffset: 0, dst: Bloc, dstOffset: Decalage, count: TailleNonce);
			Decalage += TailleNonce;

			Buffer.BlockCopy(src: TexteChiffre, srcOffset: 0, dst: Bloc, dstOffset: Decalage, count: TexteChiffre.Length);
			Decalage += TexteChiffre.Length;

			Buffer.BlockCopy(src: TagAuthentification, srcOffset: 0, dst: Bloc, dstOffset: Decalage, count: TailleTag);

			return Bloc;
		}

		/**
		 * <summary>
		 *   [FR] Déchiffre <paramref name="Bloc"/> avec la clé <paramref name="Cle"/>.  
		 *        Retourne les données en clair.  
		 *   [EN] Decrypts <paramref name="Bloc"/> with the key <paramref name="Cle"/>.  
		 *        Returns the plaintext data.
		 * </summary>
		 * <param name="Bloc">
		 *	 [FR] Bloc chiffré à déchiffrer.
		 *	 [EN] Encrypted blob to decrypt.
		 * </param>
		 * <param name="Cle">
		 *	 [FR] Clé de déchiffrement (mot de passe).
		 *	 [EN] Decryption key (password).
		 * </param>
		 **/
		public byte[] Dechiffrer(ReadOnlySpan<byte> Bloc, ReadOnlySpan<byte> Cle) {

			if(Cle.IsEmpty)
				throw new GsArgumentException(
					Message: "La clé/mot de passe ne peut pas être vide pour MotDePasse (AesCcm). " +
									 "/ Password cannot be empty for MotDePasse (AesCcm).",
					Parametre: nameof(Cle)
				);

			if(Bloc.IsEmpty)
				return [];

			if(Bloc.Length < TailleSel + TailleNonce + TailleTag)
				throw new GsFormatException(
					Message: "Bloc chiffré MotDePasse AesCcm invalide (taille trop petite). " +
									 "/ Invalid MotDePasse AesCcm encrypted block (too small).");

			byte[] BlocTampon = Bloc.ToArray();
			byte[] Secret = Cle.ToArray();

			int Decalage = 0;

			byte[] Sel = new byte[TailleSel];
			Buffer.BlockCopy(src: BlocTampon, srcOffset: Decalage, dst: Sel, dstOffset: 0, count: TailleSel);
			Decalage += TailleSel;

			byte[] Nonce = new byte[TailleNonce];
			Buffer.BlockCopy(src: BlocTampon, srcOffset: Decalage, dst: Nonce, dstOffset: 0, count: TailleNonce);
			Decalage += TailleNonce;

			int LongueurTexteChiffre = BlocTampon.Length - Decalage - TailleTag;

			byte[] TexteChiffre = new byte[LongueurTexteChiffre];
			Buffer.BlockCopy(
				src: BlocTampon,
				srcOffset: Decalage,
				dst: TexteChiffre,
				dstOffset: 0,
				count: LongueurTexteChiffre
			);
			Decalage += LongueurTexteChiffre;

			byte[] TagAuthentification = new byte[TailleTag];
			Buffer.BlockCopy(
				src: BlocTampon,
				srcOffset: Decalage,
				dst: TagAuthentification,
				dstOffset: 0,
				count: TailleTag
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

			byte[] DonneesEnClair = new byte[LongueurTexteChiffre];

			try {

				using AesCcm Aes = new(key: CleSymetrique);

				Aes.Decrypt(
					nonce: Nonce,
					ciphertext: TexteChiffre,
					tag: TagAuthentification,
					plaintext: DonneesEnClair
				);
			}
			catch(CryptographicException) {

				throw new GsValidationException(
					Message: "Le déchiffrement AES-CCM (MotDePasse) a échoué (données invalides ou clé incorrecte). " +
									 "/ AES-CCM (MotDePasse) decryption failed (invalid data or wrong key).");
			}

			return DonneesEnClair;
		}
	}
}
