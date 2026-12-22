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
using GalacticShrine.Enumeration.Securite;
using GalacticShrine.Interface.Securite;

namespace GalacticShrine.Outils.Cryptages {

	/**
   * <summary>
   *   [FR] « Aucun chiffrement » : le bloc est inchangé.  
   *   [EN] “No encryption”: passthrough.
   * </summary>
   **/
	internal sealed class AucunCryptoProvider : CryptageInterface {

		/** 
		 * <summary>
		 *   [FR] Identifiant du mode de cryptage.  
		 *   [EN] Encryption mode identifier.
		 * </summary>
		 **/
		public byte Id => 0;

		/** 
		 * <summary>
		 *   [FR] Type logique de chiffrement.  
		 *   [EN] Logical encryption type.
		 * </summary>
		 **/
		public CryptageType Type => CryptageType.Aucun;

		/** 
		 * <summary>
		 *   [FR] Nom convivial du fournisseur.  
		 *   [EN] Human-readable provider name.
		 * </summary>
		 **/
		public string Nom => "Aucun";

		/** 
		 * <summary>
		 *   [FR] Chiffre <paramref name="Donnees"/> avec la clé <paramref name="Cle"/>  
		 *        (retourne les données telles quelles).  
		 *   [EN] Encrypts <paramref name="Donnees"/> with <paramref name="Cle"/>  
		 *        (returns the data as-is).
		 * </summary>
		 * <param name="Donnees">
		 *	 [FR] Données à chiffrer.
		 *	 [EN] Data to encrypt.
		 * </param>
		 * <param name="Cle">
		 *	 [FR] Clé de chiffrement.
		 *	 [EN] Encryption key.
		 * </param>
		 * <returns>
		 *	 [FR] Bloc chiffré.
		 *	 [EN] Encrypted blob.
		 * </returns>
		 **/
		public byte[] Chiffrer(ReadOnlySpan<byte> Donnees, ReadOnlySpan<byte> Cle) {

			if(Donnees.IsEmpty)
				return [];

			byte[] Copie = new byte[Donnees.Length];
			Donnees.CopyTo(destination: Copie);
			return Copie;
		}

		/** 
		 * <summary>
		 *   [FR] Déchiffre un <paramref name="Bloc"/> avec la <paramref name="Cle"/> précédemment renvoyé par <see cref="Chiffrer"/>  
		 *        (retourne les données telles quelles).  
		 *   [EN] Decrypts a <paramref name="Bloc"/> with <paramref name="Cle"/> previously returned by <see cref="Chiffrer"/>
		 *				(returns the data as-is).
		 * </summary>
		 * <param name="Bloc">
		 *	 [FR] Bloc à déchiffrer.
		 *	 [EN] Blob to decrypt.
		 * </param>
		 * <param name="Cle">
		 *	 [FR] Clé de chiffrement.
		 *	 [EN] Encryption key.
		 * </param>
		 * <returns>
		 *	 [FR] Données déchiffrées.
		 *	 [EN] Decrypted data.
		 * </returns>
		 **/
		public byte[] Dechiffrer(ReadOnlySpan<byte> Bloc, ReadOnlySpan<byte> Cle) {

			if(Bloc.IsEmpty)
				return [];

			byte[] Copie = new byte[Bloc.Length];
			Bloc.CopyTo(destination: Copie);
			return Copie;
		}
	}
}
