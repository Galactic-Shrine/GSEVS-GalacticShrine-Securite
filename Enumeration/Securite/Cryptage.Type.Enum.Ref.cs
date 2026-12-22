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

namespace GalacticShrine.Enumeration.Securite {

	/**
   * <summary>
   *   [FR] Types de cryptage disponibles.
   *   [EN] Available encryption types.
   * </summary>
   **/
	public enum CryptageType {

		/**
     * <summary>
     *   [FR] Aucun cryptage appliqué.  
     *   [EN] No encryption applied.
     * </summary>
     **/
		Aucun = 0,

		/**
     * <summary>
     *   [FR] Cryptage par clé API.  
     *   [EN] Encryption using API key.
     * </summary>
     **/
		CleApi = 1,

		/**
     * <summary>
     *   [FR] Cryptage par mot de passe.  
     *   [EN] Encryption using password.
     * </summary>
     **/
		MotDePasse = 2,

		/**
     * <summary>
     *   [FR] Cryptage combiné (clé API + mot de passe).  
     *   [EN] Combined encryption (API key + password).
     * </summary>
     **/
		Combine = 3
	}
}
