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
using GalacticShrine.Securite.Properties;

namespace GalacticShrine.Outils.Cryptages {

	/**
   * <summary>
   *   [FR] Provider AES-256-CFB pour le mode <see cref="CryptageType.CleApi"/>.  
   *   [EN] AES-256-CFB provider for <see cref="CryptageType.CleApi"/>.
   * </summary>
   **/
	internal sealed class CleApiAesCfbProvider : CryptageInterface {

		/** 
		 * <summary>
		 *   [FR] Identifiant du mode de cryptage.  
		 *   [EN] Encryption mode identifier.
		 * </summary>
		 **/
		public byte Id => 10;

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
		public string Nom => "AES-256-CFB (CleApi)";

		/**
		 * [FR] Taille du nonce utilisé par AES-CFB (vecteur d’initialisation).
		 * [EN] Size of the nonce used by AES-CFB (initialization vector).
		 */
		private const int TailleVecteurInitialisation = 16; // IV AES (128 bits)

		/** 
		 * <summary>
		 *   [FR] Chiffre <paramref name="Donnees"/> avec la clé <paramref name="Cle"/>.  
		 *   [EN] Encrypts <paramref name="Donnees"/> with <paramref name="Cle"/>.
		 * </summary>
		 * <param name="Donnees">
		 *	 [FR] Données en clair à chiffrer.
		 *	 [EN] Plaintext data to encrypt.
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

			using Aes Algorithme = Aes.Create() ?? throw new GsOperationNonValideException(
				Message: "Impossible d’instancier AES pour AesCfb. / Unable to create AES for AesCfb."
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

			// Bloc final : [ IV | TexteChiffre ]
			byte[] Bloc = new byte[TailleVecteurInitialisation + TexteChiffre.Length];

			Buffer.BlockCopy(src: VecteurInitialisation, srcOffset: 0, dst: Bloc, dstOffset: 0, count: TailleVecteurInitialisation);
			Buffer.BlockCopy(
				src: TexteChiffre,
				srcOffset: 0,
				dst: Bloc,
				dstOffset: TailleVecteurInitialisation,
				count: TexteChiffre.Length
			);

			return Bloc;
		}

		/** 
		 * <summary>
		 *   [FR] Déchiffre <paramref name="Bloc"/> avec la clé <paramref name="Cle"/>.  
		 *   [EN] Decrypts <paramref name="Bloc"/> with <paramref name="Cle"/>.
		 * </summary>
		 * <param name="Bloc">
		 *	 [FR] Bloc chiffré à déchiffrer (incluant nonce).
		 *	 [EN] Encrypted blob to decrypt (including nonce).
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

			if(Bloc.Length <= TailleVecteurInitialisation)
				throw new GsFormatException(
					Message: "Bloc chiffré CleApi AesCfb invalide (taille trop petite). " +
									 "/ Invalid CleApi AesCfb encrypted block (too small).");

			byte[] BlocTampon = Bloc.ToArray();
			byte[] CleSymetrique = Cle.ToArray();

			// IV
			byte[] VecteurInitialisation = new byte[TailleVecteurInitialisation];
			Buffer.BlockCopy(src: BlocTampon, srcOffset: 0, dst: VecteurInitialisation, dstOffset: 0, count: TailleVecteurInitialisation);

			// Cipher
			int LongueurTexteChiffre = BlocTampon.Length - TailleVecteurInitialisation;
			byte[] TexteChiffre = new byte[LongueurTexteChiffre];

			Buffer.BlockCopy(
				src: BlocTampon,
				srcOffset: TailleVecteurInitialisation,
				dst: TexteChiffre,
				dstOffset: 0,
				count: LongueurTexteChiffre
			);

			try {

				using Aes Algorithme = Aes.Create() ?? throw new GsOperationNonValideException(
					Message: "Impossible d’instancier AES pour AesCfb. / Unable to create AES for AesCfb."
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
					Message: "Le déchiffrement AES-CFB (CleApi) a échoué (données invalides ou corrompues). " +
									 "/ AES-CFB (CleApi) decryption failed (invalid or corrupted data).");
			}
		}
	}
}
