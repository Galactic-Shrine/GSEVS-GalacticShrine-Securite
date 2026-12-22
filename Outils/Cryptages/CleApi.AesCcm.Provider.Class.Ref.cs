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
using GalacticShrine.Securite.Properties;

namespace GalacticShrine.Outils.Cryptages {

	/**
   * <summary>
   *   [FR] Provider AES-256-CCM pour le mode <see cref="CryptageType.CleApi"/>.  
   *   [EN] AES-256-CCM provider for <see cref="CryptageType.CleApi"/>.
   * </summary>
   **/
	internal sealed class CleApiAesCcmProvider : CryptageInterface {

		/** 
		 * <summary>
		 *   [FR] Identifiant du mode de cryptage.  
		 *   [EN] Encryption mode identifier.
		 * </summary>
		 **/
		public byte Id => 4;

		/** 
		 * <summary>
		 *   [FR] Type logique de chiffrement.  
		 *   [EN] Logical encryption type.
		 * </summary>
		 **/
		public CryptageType Type => CryptageType.CleApi;

		/** 
		 * <summary>
		 *   [FR] Nom convivial du fournisseur.  
		 *   [EN] Human-readable provider name.
		 * </summary>
		 **/
		public string Nom => "AES-256-CCM (CleApi)";

		/**
		 * [FR] Taille du nonce utilisé par AES-GCM.
		 * [EN] Size of the nonce used by AES-GCM.
		 */
		private const int TailleNonce = 12; // Nonce autorisé par AesCcm (7–13)

		/**
		 * [FR] Taille du tag d’authentification utilisé par AES-GCM.
		 * [EN] Size of the authentication tag used by AES-GCM.
		 */
		private const int TailleTag   = 16; // tag 128 bits

		/** 
		 * <summary>
		 *   [FR] Chiffre <paramref name="Donnees"/> avec la clé <paramref name="Cle"/>.  
		 *        Retourne un bloc unique prêt à stocker (incluant nonce).  
		 *   [EN] Encrypts <paramref name="Donnees"/> with <paramref name="Cle"/>.  
		 *        Returns a single store-ready blob (including nonce).
		 * </summary>
		 * <param name="Donnees">
		 *	 [FR] Données à chiffrer.
		 *	 [EN] Data to encrypt.
		 * </param>
		 * <param name="Cle">
		 *	 [FR] Clé de chiffrement (32 octets pour AES-256).
		 *	 [EN] Encryption key (32 bytes for AES-256).
		 * </param>
		 **/
		public byte[] Chiffrer(ReadOnlySpan<byte> Donnees, ReadOnlySpan<byte> Cle) {

			if(Cle.Length != 32)
				throw new GsArgumentException(
					Message: Resources.TailleCleInvalide,
					Parametre: nameof(Cle)
				);

			if(Donnees.IsEmpty)
				return [];

			byte[] CleSymetrique = Cle.ToArray();
			byte[] DonneesEnClair = Donnees.ToArray();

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

			byte[] Bloc = new byte[TailleNonce + TexteChiffre.Length + TailleTag];

			Buffer.BlockCopy(src: Nonce, srcOffset: 0, dst: Bloc, dstOffset: 0, count: TailleNonce);
			Buffer.BlockCopy(src: TexteChiffre, srcOffset: 0, dst: Bloc, dstOffset: TailleNonce, count: TexteChiffre.Length);
			Buffer.BlockCopy(
				src: TagAuthentification,
				srcOffset: 0,
				dst: Bloc,
				dstOffset: TailleNonce + TexteChiffre.Length,
				count: TailleTag
			);

			return Bloc;
		}

		/** 
		 * <summary>
		 *   [FR] Déchiffre <paramref name="Bloc"/> avec la clé <paramref name="Cle"/>.  
		 *   [EN] Decrypts <paramref name="Bloc"/> with <paramref name="Cle"/>.
		 * </summary>
		 * <param name="Bloc">
		 *	 [FR] Bloc chiffré à déchiffrer (incluant nonce/tag).
		 *	 [EN] Encrypted blob to decrypt (including nonce/tag).
		 * </param>
		 * <param name="Cle">
		 *	 [FR] Clé de déchiffrement (32 octets pour AES-256).
		 *	 [EN] Decryption key (32 bytes for AES-256).
		 * </param>
		 **/
		public byte[] Dechiffrer(ReadOnlySpan<byte> Bloc, ReadOnlySpan<byte> Cle) {

			if(Cle.Length != 32)
				throw new GsArgumentException(
					Message: Resources.TailleCleInvalide,
					Parametre: nameof(Cle)
				);

			if(Bloc.IsEmpty)
				return [];

			if(Bloc.Length < TailleNonce + TailleTag)
				throw new GsFormatException(
					Message: "Bloc chiffré CleApi AesCcm invalide (taille trop petite). " +
									 "/ Invalid CleApi AesCcm encrypted block (too small).");

			byte[] CleSymetrique = Cle.ToArray();
			byte[] BlocTampon = Bloc.ToArray();

			byte[] Nonce = new byte[TailleNonce];
			Buffer.BlockCopy(src: BlocTampon, srcOffset: 0, dst: Nonce, dstOffset: 0, count: TailleNonce);

			int LongueurTexteChiffre = BlocTampon.Length - TailleNonce - TailleTag;

			byte[] TexteChiffre = new byte[LongueurTexteChiffre];
			byte[] TagAuthentification = new byte[TailleTag];

			Buffer.BlockCopy(
				src: BlocTampon,
				srcOffset: TailleNonce,
				dst: TexteChiffre,
				dstOffset: 0,
				count: LongueurTexteChiffre
			);
			Buffer.BlockCopy(
				src: BlocTampon,
				srcOffset: TailleNonce + LongueurTexteChiffre,
				dst: TagAuthentification,
				dstOffset: 0,
				count: TailleTag
			);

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
					Message: "Le déchiffrement AES-CCM (CleApi) a échoué (données invalides ou corrompues). " +
									 "/ AES-CCM (CleApi) decryption failed (invalid or corrupted data).");
			}

			return DonneesEnClair;
		}
	}
}
