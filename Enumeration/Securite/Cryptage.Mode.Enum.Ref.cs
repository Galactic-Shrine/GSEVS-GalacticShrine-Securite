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
   *   [FR] Modes de cryptage disponibles.
   *   [EN] Available encryption modes.
   * </summary>
   **/
	public enum CryptageMode {

		/**
     * <summary>
     *   [FR] Aucun.
     *   [EN] None.
     * </summary>
     **/
		Aucun,

		/**
     * <summary>
     *   [FR] AES en mode GCM (authentifié, recommandé).
     *   [EN] AES in GCM mode (authenticated, recommended).
     * </summary>
     **/
		AesGcm,

		/**
     * <summary>
     *   [FR] AES en mode CBC (nécessite un HMAC séparé pour l’intégrité).
     *   [EN] AES in CBC mode (requires separate HMAC for integrity).
     * </summary>
     **/
		AesCbc,

		/**
     * <summary>
     *   [FR] AES en mode CFB (non recommandé pour les nouvelles applications).
     *   [EN] AES in CFB mode (not recommended for new applications).
     * </summary>
     **/
		AesCfb,

		/**
     * <summary>
     *   [FR] AES en mode CCM (authentifié, alternative à GCM).
     *   [EN] AES in CCM mode (authenticated, alternative to GCM).
     * </summary>
     **/
		AesCcm,
	}
}
