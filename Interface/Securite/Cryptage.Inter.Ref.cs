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

using GalacticShrine.Enumeration.Securite;

namespace GalacticShrine.Interface.Securite {

	/**
   * <summary>
   *   [FR] Interface d’abstraction d’un fournisseur de chiffrement.  
   *   [EN] Encryption provider abstraction interface.
   * </summary>
   **/
	public interface CryptageInterface {


		/**
     * <summary>
     *   [FR] Identifiant binaire écrit dans l’index (doit rester stable).  
     *   [EN] Binary identifier written in the index (must remain stable).
     * </summary>
     **/
		byte Id { get; }

		/**
     * <summary>
     *   [FR] Type logique de chiffrement.  
     *   [EN] Logical encryption type.
     * </summary>
     **/
		CryptageType Type { get; }

		/**
     * <summary>
     *   [FR] Nom convivial du fournisseur.  
     *   [EN] Human-readable provider name.
     * </summary>
     **/
		string Nom { get; }

		/**
     * <summary>
     *   [FR] Chiffre <paramref name="Donnees"/> avec la clé <paramref name="Cle"/>.  
     *        Retourne un bloc unique prêt à stocker (incluant header/nonce éventuel).  
     *   [EN] Encrypts <paramref name="Donnees"/> with <paramref name="Cle"/>.  
     *        Returns a single store-ready blob (including any header/nonce).
     * </summary>
     **/
		byte[] Chiffrer(System.ReadOnlySpan<byte> Donnees, System.ReadOnlySpan<byte> Cle);

		/**
     * <summary>
     *   [FR] Déchiffre <paramref name="Bloc"/> avec la clé <paramref name="Cle"/>.  
     *   [EN] Decrypts <paramref name="Bloc"/> with <paramref name="Cle"/>.
     * </summary>
     **/
		byte[] Dechiffrer(System.ReadOnlySpan<byte> Bloc, System.ReadOnlySpan<byte> Cle);
	}
}
